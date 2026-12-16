#!/usr/bin/env bash
# K19 — live check of bpf/netra_dropinfo.c fill_tuple() on nonlinear skbs and on
# skbs whose network header was never set.  Linux, root, LOCAL/isolated use only.
#
#   (a) ports are read with bpf_probe_read_kernel(head + nh + l4off): raw head
#       bytes, no check against the linear tail (skb->tail). For an skb whose
#       headers are not in the linear area those bytes are stale.
#   (b) nh == 0 on a freshly allocated skb (only mac/transport headers are
#       initialised to ~0 by __alloc_skb; network_header is zeroed) is accepted
#       as a valid offset (only NH_UNSET==0xFFFF is rejected).
#
# Lab (script-owned, removed on exit): netns k19ns holding veth k19b 10.19.0.2/24,
# root side veth k19a 10.19.0.1/24. The sensor is loaded in-process by
# bpf/integration/k19_dropinfo_test.go (nothing is pinned, nothing is attached to
# any interface; the only attachment is the skb:kfree_skb tracepoint, which sees
# every drop in the kernel, so other drops are simply ignored by the comparison).
# Drops are made with a tc clsact "matchall drop" filter on k19a egress / k19b
# ingress (TC_EGRESS / TC_INGRESS kfree_skb), on an established TCP flow with a
# fixed source port, once with 1 MiB writes (TSO/GSO super-packets) and once with
# 64 B writes.
#
# Run (inside the test container, as root, repo root as cwd):
#   bash scripts/k19-dropinfo-nonlinear.sh
# Last line: K19 RESULT: PASS|FINDING|INCONCLUSIVE <reason>
set -uo pipefail

NS=k19ns; VA=k19a; VB=k19b; IPA=10.19.0.1; IPB=10.19.0.2
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
W="${K19_WORKDIR:-/tmp/k19.$$}"

# ---------------------------------------------------------------- helper mode
# `k19-dropinfo-nonlinear.sh traffic <case> <src> <dst> <sport> <dport>` is run by the
# Go test for every case, while the sensor is loaded.
if [[ "${1:-}" == traffic ]]; then
  case_="$2"; src="$3"; dst="$4"; sport="$5"; dport="$6"
  W="${K19_WORKDIR:?}"
  drop_off() {
    tc filter del dev $VA egress 2>/dev/null; ip netns exec $NS tc filter del dev $VB ingress 2>/dev/null; true
  }
  if [[ "$case_" == raw ]]; then
    tc filter add dev $VA egress matchall action drop || exit 3
    python3 - "$VA" <<'PY'
import socket, struct, sys, time
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b)//2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
def ip_udp(src, dst, sp, dp):
    udp = struct.pack("!HHHH", sp, dp, 8+4, 0) + b"k19!"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(udp), 1, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return ip + udp
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((sys.argv[1], 0))
good = b"\xaa\xbb\xcc\xdd\xee\x01" + b"\xaa\xbb\xcc\xdd\xee\x02" + b"\x08\x00" + ip_udp("10.19.0.1", "10.19.0.2", 4000, 5000)
# Bait: ethertype says IPv4 but the payload is not an IP header (version nibble 6).
# Ethernet bytes are chosen so that, IF the sensor reads from head+0 (nh==0) the
# frame looks like IPv4/UDP: byte0=0x45, byte9=17 (src MAC[3]), bytes 12..15 =
# ethertype+payload, 16..19 = payload.  A correct reading gives NO_TUPLE.
bait = b"\x45\x00\x00\x00\x00\x00" + b"\x00\x00\x00\x11\x00\x00" + b"\x08\x00" + b"\x60" + b"\x00"*30
for i in range(20):
    s.send(good); s.send(bait); time.sleep(0.01)
PY
    rc=$?; drop_off; exit $rc
  fi

  mode="${case_#*-}"; where="${case_%%-*}"      # e.g. egress-big
  chunk=64; [[ "$mode" == big ]] && chunk=1048576
  python3 - "$src" "$sport" "$dst" "$dport" "$chunk" "$SELF" "$where" <<'PY' || exit 4
import socket, subprocess, sys, time
src, sport, dst, dport, chunk, self, where = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), sys.argv[6], sys.argv[7]
c = socket.socket(); c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
c.bind((src, sport)); c.settimeout(3); c.connect((dst, dport))
c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
# install the drop AFTER the handshake, so data segments (not SYNs) are what is dropped
if where == "egress": subprocess.check_call(["tc", "filter", "add", "dev", "k19a", "egress", "matchall", "action", "drop"])
else: subprocess.check_call(["ip", "netns", "exec", "k19ns", "tc", "filter", "add", "dev", "k19b", "ingress", "matchall", "action", "drop"])
c.settimeout(0.2)
buf = b"x" * chunk
end = time.time() + 1.5
while time.time() < end:
    try: c.send(buf)
    except (socket.timeout, BlockingIOError): pass
    except OSError: break
time.sleep(0.8)   # RTO retransmits of the same skbs
if where == "egress": subprocess.call(["tc", "filter", "del", "dev", "k19a", "egress"])
else: subprocess.call(["ip", "netns", "exec", "k19ns", "tc", "filter", "del", "dev", "k19b", "ingress"])
c.close()
PY
  exit 0
fi

# ------------------------------------------------------------------ main mode
RES_FILE=""
cleanup() {
  ip netns pids $NS 2>/dev/null | xargs -r kill 2>/dev/null
  ip link del $VA 2>/dev/null
  ip netns del $NS 2>/dev/null
  [[ -n "$W" && "$W" == /tmp/k19.* ]] && rm -rf "$W"
}
trap cleanup EXIT INT TERM
result() { echo "K19 RESULT: $*"; exit 0; }

[[ $EUID -eq 0 ]] || result "INCONCLUSIVE must run as root"
for t in ip tc python3 clang go; do command -v $t >/dev/null || result "INCONCLUSIVE missing tool: $t"; done
[[ -r /sys/kernel/btf/vmlinux ]] || result "INCONCLUSIVE no kernel BTF"
ROOT="$(cd "$(dirname "$SELF")/.." && pwd)"; cd "$ROOT"
mkdir -p "$W"; export K19_WORKDIR="$W"
ip link show $VA >/dev/null 2>&1 && result "INCONCLUSIVE $VA already exists (not ours); refusing to touch it"
ip netns list 2>/dev/null | grep -qw $NS && result "INCONCLUSIVE netns $NS already exists; refusing to touch it"

echo "==> kernel $(uname -r); building object"
ARCH="$(uname -m)"; INC="/usr/include/${ARCH}-linux-gnu"
[[ -d "$INC" ]] || INC=/usr/include
clang -target bpfel -O2 -g -Wall -Wextra -Werror -I"$INC" -c bpf/netra_dropinfo.c -o "$W/netra_dropinfo.o" || result "INCONCLUSIVE object build failed"

echo "==> lab"
ip netns add $NS && ip link add $VA type veth peer name $VB netns $NS || result "INCONCLUSIVE cannot create veth/netns"
ip addr add $IPA/24 dev $VA && ip link set $VA up
ip netns exec $NS sh -c "ip addr add $IPB/24 dev $VB && ip link set $VB up && ip link set lo up && sysctl -qw net.ipv6.conf.all.disable_ipv6=1"
sysctl -qw net.ipv6.conf.$VA.disable_ipv6=1 2>/dev/null
tc qdisc add dev $VA clsact || result "INCONCLUSIVE tc clsact unavailable on $VA"
ip netns exec $NS tc qdisc add dev $VB clsact || result "INCONCLUSIVE tc clsact unavailable on $VB"
# No ping binary in the sandbox image: wait for both ends to be up and for ARP to resolve over a TCP probe instead.
for _i in $(seq 1 20); do
  ip -br link show $VA 2>/dev/null | grep -q "UP" && ip netns exec $NS ip -br link show $VB 2>/dev/null | grep -q "UP" && break
  sleep 0.25
done
python3 - "$IPB" <<'PYEOF' || result "INCONCLUSIVE veth pair not reachable"
import socket,sys
s=socket.socket(); s.settimeout(2)
try: s.connect((sys.argv[1], 9))
except ConnectionRefusedError: sys.exit(0)   # RST from the peer proves the path works
except Exception: sys.exit(1)
sys.exit(0)
PYEOF
for d in "$VA" "ns:$VB"; do
  if command -v ethtool >/dev/null; then
    if [[ $d == ns:* ]]; then ip netns exec $NS ethtool -k ${d#ns:} 2>/dev/null; else ethtool -k $d 2>/dev/null; fi | grep -E 'tcp-segmentation|generic-segmentation|generic-receive' | tr '\n' ' '; echo
  fi
done

# Cases: server-side sinks for each (one per dport; cases use base+1000 offsets).
CASES="egress-big egress-small ingress-big ingress-small"
# server-side sinks: accept and drain
python3 - <<'PY' >"$W/sink.py"
print('''import socket, sys, threading
def drain(c):
    try:
        while c.recv(65536): pass
    except OSError: pass
    c.close()
def serve(p):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.19.0.2", p)); s.listen(8)
    while True:
        c, _ = s.accept(); threading.Thread(target=drain, args=(c,), daemon=True).start()
for p in map(int, sys.argv[1:]):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()''')
PY
PORTS=""; b=41000; for _ in $CASES; do PORTS="$PORTS $((b+1000))"; b=$((b+7)); done
ip netns exec $NS python3 "$W/sink.py" $PORTS >"$W/sink.log" 2>&1 &
sleep 0.5

echo "==> run (loads the sensor in-process; per-case verdicts follow)"
K19_SCRIPT="$SELF" K19_CASES="$CASES" K19_RAW=1 NETRA_BPF_DROPINFO_TEST_OBJECT="$W/netra_dropinfo.o" \
  go test -tags=bpfintegration -count=1 -v -run 'TestK19DropInfoPortsLive$' ./bpf/integration/ >"$W/go.out" 2>&1
rc=$?
grep -E '^K19CASE|^--- |^(FAIL|ok|panic)' "$W/go.out"
if [[ $rc -ne 0 ]] && ! grep -q '^K19CASE' "$W/go.out"; then
  tail -20 "$W/go.out"; result "INCONCLUSIVE go test failed before any case (load/verifier/build?)"
fi

n_match=$(grep -c '^K19CASE .* MATCH ' "$W/go.out")
n_mis=$(grep -c '^K19CASE .* MISMATCH ' "$W/go.out")
n_nod=$(grep -c '^K19CASE .* \(NODROP\|ERROR\) ' "$W/go.out")
echo "==> match=$n_match mismatch=$n_mis nodrop/error=$n_nod"
if (( n_mis > 0 )); then
  result "FINDING $(grep '^K19CASE .* MISMATCH ' "$W/go.out" | awk '{print $2}' | tr '\n' ',')recorded tuple differs from the real flow"
elif (( n_match == 0 )); then
  result "INCONCLUSIVE no case produced an attributable drop (tc drop reason may not reach kfree_skb here)"
elif (( n_nod > 0 )); then
  result "INCONCLUSIVE $n_match case(s) matched but $n_nod produced no drop: $(grep '^K19CASE .* \(NODROP\|ERROR\) ' "$W/go.out" | awk '{print $2}' | tr '\n' ',')"
fi
result "PASS all $n_match cases recorded the exact tuple (note: veth TX skbs keep their headers linear, so this does not by itself disprove the nonlinear-head concern; see source reading)"
