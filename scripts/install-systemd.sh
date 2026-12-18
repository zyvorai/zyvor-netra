#!/usr/bin/env bash
# Netra — install or remove the systemd services (docs/run-modes.md)
#
# Installs prebuilt binaries, the eBPF objects and the units. It never builds,
# never overwrites an existing env file, never generates or prints a secret, and
# never starts a service (you edit the env file first, then enable it).
#
#   sudo ./scripts/install-systemd.sh install   controller|agent|all
#   sudo ./scripts/install-systemd.sh uninstall controller|agent|all [--purge]
#
# Options:
#   --bin-dir DIR   built binaries (default ./bin; make build)
#   --bpf-dir DIR   built *.o objects (default ./bpf; make bpf)
#   --web-dir DIR   built web UI (default ./web/dist; controller only, optional)
#   --prefix DIR    binary prefix (default /usr/local)
#   --root DIR      stage under DIR: no user creation, chown or systemctl
#   --purge         uninstall also removes env files, /var/lib/netra, the BPF pins
set -euo pipefail

cd "$(dirname "$0")/.."
REPO=$PWD

action=${1:-}
target=${2:-}
case "$action" in -h|--help|"") sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;; esac
shift 2 || true

bin_dir=$REPO/bin bpf_dir=$REPO/bpf web_dir=$REPO/web/dist
prefix=/usr/local root="" purge=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin-dir) bin_dir=${2:?--bin-dir needs a value}; shift 2 ;;
    --bpf-dir) bpf_dir=${2:?--bpf-dir needs a value}; shift 2 ;;
    --web-dir) web_dir=${2:?--web-dir needs a value}; shift 2 ;;
    --prefix)  prefix=${2:?--prefix needs a value}; shift 2 ;;
    --root)    root=${2:?--root needs a value}; shift 2 ;;
    --purge)   purge=true; shift ;;
    *) echo "install-systemd: unknown option $1" >&2; exit 2 ;;
  esac
done
case "$action" in install|uninstall) ;; *) echo "install-systemd: action must be install or uninstall" >&2; exit 2 ;; esac
case "$target" in controller|agent|all) ;; *) echo "install-systemd: target must be controller, agent or all" >&2; exit 2 ;; esac

want_controller=false want_agent=false
[[ $target != agent ]] && want_controller=true
[[ $target != controller ]] && want_agent=true

if [[ -z $root && $EUID -ne 0 ]]; then
  echo "install-systemd: run as root (or stage with --root DIR)" >&2
  exit 1
fi

R=$root
unit_dir=$R/etc/systemd/system
etc_dir=$R/etc/netra
bin_dst=$R$prefix/bin
bpf_dst=$R/opt/netra/bpf
web_dst=$R$prefix/share/netra/web
state_dir=$R/var/lib/netra
pin_dir=$R/sys/fs/bpf/netra
bpf_objects=(netra_tc netra_edge_intel netra_capture netra_tlsfp netra_tcpevents
  netra_dropinfo netra_nodeiso netra_l7sample netra_ssl netra_rtnl)

systemctl_do() { [[ -n $root ]] || systemctl "$@"; }

install_bin() { # name
  [[ -x $bin_dir/$1 ]] || { echo "install-systemd: missing $bin_dir/$1 (run make build)" >&2; exit 1; }
  install -d -m 755 "$bin_dst"
  install -m 755 "$bin_dir/$1" "$bin_dst/$1"
}

install_env() { # example-file destination-name
  local dst=$etc_dir/$2
  install -d -m 755 "$etc_dir"
  if [[ -e $dst ]]; then
    echo "kept existing $dst"
  else
    install -m 600 "deploy/systemd/$1" "$dst"
    echo "created $dst (placeholders: edit it before starting)"
  fi
}

do_install() {
  install -d -m 755 "$unit_dir"
  if $want_controller; then
    install_bin netrad
    [[ -n $root ]] || id -u netra >/dev/null 2>&1 ||
      useradd --system --no-create-home --home-dir /var/lib/netra --shell /usr/sbin/nologin netra
    if [[ -d $web_dir ]]; then
      install -d -m 755 "$web_dst"
      cp -R "$web_dir"/. "$web_dst"/
    else
      echo "note: no $web_dir; the controller will serve the API without the web UI"
    fi
    install_env netrad.env.example netrad.env
    install -m 644 deploy/systemd/netrad.service "$unit_dir/netrad.service"
  fi
  if $want_agent; then
    install_bin netra-agent
    install_bin netra-doctor
    install -d -m 755 "$bpf_dst"
    for o in "${bpf_objects[@]}"; do
      [[ -f $bpf_dir/$o.o ]] || { echo "install-systemd: missing $bpf_dir/$o.o (run make bpf)" >&2; exit 1; }
      install -m 644 "$bpf_dir/$o.o" "$bpf_dst/$o.o"
    done
    install_env netra-agent.env.example netra-agent.env
    install -m 644 deploy/systemd/netra-agent.service "$unit_dir/netra-agent.service"
  fi
  systemctl_do daemon-reload
  cat <<MSG
Installed ($target). Nothing was started. Next:
  1. Put real keys in the env file(s) under /etc/netra (never commit them).
  2. Controller: systemctl enable --now netrad
  3. Agent:      systemctl enable --now netra-agent
See docs/run-modes.md.
MSG
}

do_uninstall() {
  if $want_agent; then
    systemctl_do disable --now netra-agent 2>/dev/null || true
    rm -f "$unit_dir/netra-agent.service" "$bin_dst/netra-agent" "$bin_dst/netra-doctor"
    for o in "${bpf_objects[@]}"; do rm -f "$bpf_dst/$o.o"; done
    rmdir "$bpf_dst" "$R/opt/netra" 2>/dev/null || true
    if $purge; then rm -f "$etc_dir/netra-agent.env"; rm -rf "$pin_dir"; fi
  fi
  if $want_controller; then
    systemctl_do disable --now netrad 2>/dev/null || true
    rm -f "$unit_dir/netrad.service" "$bin_dst/netrad"
    rm -rf "$web_dst"
    if $purge; then rm -f "$etc_dir/netrad.env"; rm -rf "$state_dir"; fi
  fi
  rmdir "$etc_dir" 2>/dev/null || true
  systemctl_do daemon-reload
  if $purge; then
    echo "Uninstalled ($target) and purged env files, state and BPF pins. The netra user was kept."
  else
    echo "Uninstalled ($target). Kept env files, /var/lib/netra and /sys/fs/bpf/netra (use --purge to remove them)."
  fi
}

"do_$action"
