#!/usr/bin/env bash
# Bootstrap K3s (CNI-less) + Cilium 1.20 with Hubble Relay for Netra.
# Idempotent. Pattern mirrors PacketWolf remote K3s bootstrap.
#
# Cilium is installed only on a cluster that has no CNI: the K3s this script
# installs, or one left without a CNI by an earlier run. A cluster that already
# has another CNI (a stock K3s runs flannel) is left as it is; Netra does not
# need Cilium.
set -euo pipefail

export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

had_k3s=true
if ! command -v k3s >/dev/null 2>&1; then
  had_k3s=false
  if [[ -e "${NETRA_KUBELET_CONF:-/etc/kubernetes/kubelet.conf}" ]]; then
    echo "This host already belongs to a Kubernetes cluster that is not K3s; not installing K3s beside it." >&2
    echo "Install Netra there with Helm (docs/install.md)." >&2
    exit 1
  fi
  echo "Installing K3s without flannel/kube-proxy (Cilium will own networking)..."
  curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--disable=traefik --flannel-backend=none --disable-network-policy --disable-kube-proxy" sh -
fi

# Binary present but unit missing/stopped (partial uninstall, host reuse).
if ! systemctl is-active --quiet k3s 2>/dev/null; then
  echo "Starting K3s..."
  if [[ ! -f /etc/systemd/system/k3s.service ]]; then
    curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--disable=traefik --flannel-backend=none --disable-network-policy --disable-kube-proxy" sh -
  else
    sudo systemctl enable --now k3s
  fi
  for _ in $(seq 1 60); do
    if k3s kubectl get --raw=/readyz >/dev/null 2>&1; then
      break
    fi
    sleep 2
  done
fi

export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"
if [[ ! -r "$KUBECONFIG" ]]; then
  mkdir -p "$HOME/.kube"
  # shellcheck disable=SC2024 # only the read needs root; the copy belongs in the caller's own $HOME
  sudo cat /etc/rancher/k3s/k3s.yaml > "$HOME/.kube/netra-k3s.yaml"
  chmod 600 "$HOME/.kube/netra-k3s.yaml"
  export KUBECONFIG="$HOME/.kube/netra-k3s.yaml"
fi

kubectl_bin() {
  if command -v kubectl >/dev/null 2>&1; then
    kubectl "$@"
  else
    k3s kubectl "$@"
  fi
}

if ! command -v helm >/dev/null 2>&1; then
  curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
fi

# Point Cilium at the host apiserver before ClusterIP works. On some lab
# networks 10.43.0.0/16 is routed to the LAN gateway, so hitting
# https://10.43.0.1:443 returns a foreign cert (x509 unknown authority).
HOST_IP="$(hostname -I | awk '{print $1}')"
CILIUM_API_SETS=(
  --set "k8sServiceHost=${HOST_IP}"
  --set k8sServicePort=6443
)

# Says why this cluster must not be given a CNI, or nothing when it has none.
existing_cni() {
  local nodes conf
  if ! nodes="$(kubectl_bin get nodes -o 'jsonpath={range .items[*]}{.status.conditions[?(@.type=="Ready")].status}{" "}{.metadata.annotations.flannel\.alpha\.coreos\.com/backend-type}{"\n"}{end}')"; then
    echo "its nodes cannot be listed"
    return 0
  fi
  if grep -q '^True' <<<"$nodes"; then
    echo "a node is Ready, so a CNI is already running"
    return 0
  fi
  if grep -Eq '^[A-Za-z]* +[^ ]' <<<"$nodes"; then
    echo "its nodes carry flannel annotations"
    return 0
  fi
  # shellcheck disable=SC2086 # a list of directories
  conf="$(sudo find ${NETRA_CNI_CONF_DIRS:-/etc/cni/net.d /var/lib/rancher/k3s/agent/etc/cni/net.d} \
    -maxdepth 1 \( -name '*.conf' -o -name '*.conflist' \) 2>/dev/null || true)"
  if [[ -n "$conf" ]]; then
    echo "it has a CNI configuration: ${conf%%$'\n'*}"
  fi
}

cilium_ds="$(kubectl_bin get daemonset -n kube-system cilium --ignore-not-found -o name)"
if [[ -z "$cilium_ds" ]]; then
  if $had_k3s; then
    why="$(existing_cni)"
    if [[ -n "$why" ]]; then
      echo "Not installing Cilium: this cluster was here before and ${why}."
      echo "Leaving its networking alone; Netra works on any CNI."
      exit 0
    fi
  fi
  echo "Installing Cilium 1.20.0 with Hubble Relay..."
  helm repo add cilium https://helm.cilium.io/ 2>/dev/null || true
  helm repo update cilium 2>/dev/null || true
  helm install cilium cilium/cilium --version 1.20.0 --namespace kube-system \
    "${CILIUM_API_SETS[@]}" \
    --set operator.replicas=1 \
    --set kubeProxyReplacement=true \
    --set hubble.enabled=true \
    --set hubble.relay.enabled=true \
    --set hubble.ui.enabled=false \
    --set hubble.metrics.enabled="{dns,drop,tcp,flow,icmp,http}" \
    --wait --timeout 300s
else
  # Repair installs that landed without host API (chicken-and-egg / route leak).
  cur_host="$(kubectl_bin -n kube-system get cm cilium-config -o jsonpath='{.data.k8s-service-host}' 2>/dev/null || true)"
  # Only a Cilium that is not coming up: a healthy one is not ours to upgrade.
  if [[ -z "$cur_host" || "$cur_host" == "10.43.0.1" ]] &&
    ! kubectl_bin -n kube-system rollout status ds/cilium --timeout=30s >/dev/null 2>&1; then
    echo "Updating Cilium to use host apiserver ${HOST_IP}:6443..."
    helm repo add cilium https://helm.cilium.io/ 2>/dev/null || true
    helm upgrade cilium cilium/cilium --version 1.20.0 --namespace kube-system \
      --reuse-values \
      "${CILIUM_API_SETS[@]}" \
      --wait --timeout 300s
  fi
fi

kubectl_bin -n kube-system rollout status ds/cilium --timeout=300s || true
echo "K3s + Cilium baseline ready"
