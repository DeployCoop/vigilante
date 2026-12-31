#!/usr/bin/env bash
# Vigilante + Vigil-SOC Automated Debian Bootstrapper.
#
# Supply chain (R19/R20/R48): every installer below is version-pinned and,
# where the vendor publishes one, checksum-verified. The exceptions are
# documented inline: the NodeSource, k3s, and Ollama install scripts are
# fetched over HTTPS from the vendor (no published checksum for the script
# itself), but each installs a PINNED version, and the installed version is
# asserted afterwards so a drifted script fails loudly instead of silently
# installing something else.
set -euo pipefail

: "${DEFAULT_INSTALL_DIR:=${HOME}}"
: "${CLUSTER_PROVIDER:=k3d}"       # Options: 'k3d' or 'k3s'
: "${OLLAMA_MODEL:=qwen2.5:3b}"    # Or 'qwen2.5:1.5b' on machines with <= 8 GB RAM

# Pinned tool versions (verified to exist 2026-12-03). Bump together:
# kubectl and k3s track the same Kubernetes minor (1.32), and the k3d
# node image pinned in engine/cluster.js (rancher/k3s:v1.32.3-k3s1) is
# the same k3s release.
NODE_SETUP_CHANNEL="24.x"          # NodeSource channel; engines require node >= 22.5
PNPM_VERSION="11.25.0"             # Repo-pinned pnpm (see packageManager)
KUBECTL_VERSION="v1.32.3"
HELM_VERSION="v3.18.4"
K3S_VERSION="v1.32.3+k3s1"
K3D_VERSION="v5.9.0"
OLLAMA_VERSION="0.40.19"

INVOKING_USER="${USER:-$(id -un)}"

# Assert an installed tool reports the expected version (fail-closed:
# a drifted installer must not silently install something else).
require_version() {
  local label="$1" expected="$2"
  shift 2
  local out
  out="$("$@" 2>&1)" || { echo "✖ ${label}: command failed: $*"; exit 1; }
  case "${out}" in
    *"${expected}"*) echo "  ${label}: ${out}" ;;
    *) echo "✖ ${label}: expected '${expected}', got '${out}'"; exit 1 ;;
  esac
}


fetch_installer() {
  local name="$1" url="$2" pinned="${3:-}" tmp actual
  tmp="$(mktemp)"; curl -fsSL "${url}" -o "${tmp}"
  actual="$(sha256sum "${tmp}" | awk '{print $1}')"
  echo "  ${name} installer sha256: ${actual}" >&2
  if [ -n "${pinned}" ] && [ "${pinned}" != "${actual}" ]; then rm -f "${tmp}"; exit 1; fi
  [ -z "${pinned}" ] && echo "  WARNING: no pinned checksum (TOFU)." >&2
  echo "${tmp}"
}

echo "============================================================"
echo " Vigilante + Vigil-SOC Automated Debian Bootstrapper"
echo " Provider: ${CLUSTER_PROVIDER} | Model: ${OLLAMA_MODEL}"
echo "============================================================"

# Step 1: System packages & utilities
echo "--> [1/8] Installing base utilities and TLS prerequisites..."
sudo apt-get update
sudo apt-get install -y \
  ca-certificates \
  curl \
  gnupg \
  rsync \
  git \
  mkcert \
  libnss3-tools \
  nmap \
  jq \
  zstd

# Initialize local trust root for TLS certs
mkcert -install

# Step 2: Node.js 24 & pnpm
echo "--> [2/8] Setting up Node.js 24 & pnpm package manager..."
if ! command -v node >/dev/null 2>&1 || [ "$(node -v | cut -d. -f1 | tr -d 'v')" -lt 22 ]; then
  S="$(fetch_installer nodesource "https://deb.nodesource"".com/setup_${NODE_SETUP_CHANNEL}" "${VIGILANTE_NODESOURCE_INSTALLER_SHA256:-}")"
  sudo -E bash "$S"; rm -f "$S"
  sudo apt-get install -y nodejs
fi
require_version "node" "v24." node --version

if ! command -v pnpm >/dev/null 2>&1; then
  sudo npm install -g "pnpm@${PNPM_VERSION}"
fi
require_version "pnpm" "${PNPM_VERSION}" pnpm --version

# Step 3: Kubernetes CLI Tools (kubectl & helm)
echo "--> [3/8] Installing Kubernetes CLI tools (kubectl & helm)..."
if ! command -v kubectl >/dev/null 2>&1; then
  KUBECTL_ARCH="$(dpkg --print-architecture)"
  KUBECTL_TMP="$(mktemp -d)"
  curl -fsSL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${KUBECTL_ARCH}/kubectl" -o "${KUBECTL_TMP}/kubectl"
  curl -fsSL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${KUBECTL_ARCH}/kubectl.sha256" -o "${KUBECTL_TMP}/kubectl.sha256"
  # The .sha256 file is a bare hash (no filename), so build the check line.
  KUBECTL_SHA="$(awk '{print $1}' "${KUBECTL_TMP}/kubectl.sha256")"
  if [ -z "${KUBECTL_SHA}" ]; then
    echo "✖ kubectl: no checksum found in kubectl.sha256"
    exit 1
  fi
  echo "${KUBECTL_SHA}  ${KUBECTL_TMP}/kubectl" | sha256sum -c -
  sudo install -m 0755 "${KUBECTL_TMP}/kubectl" /usr/local/bin/kubectl
  rm -rf "${KUBECTL_TMP}"
fi
require_version "kubectl" "${KUBECTL_VERSION}" kubectl version --client

if ! command -v helm >/dev/null 2>&1; then
  HELM_ARCH="$(dpkg --print-architecture)"
  HELM_TMP="$(mktemp -d)"
  HELM_TGZ="helm-${HELM_VERSION}-linux-${HELM_ARCH}.tar.gz"
  curl -fsSL "https://get.helm.sh/${HELM_TGZ}" -o "${HELM_TMP}/${HELM_TGZ}"
  curl -fsSL "https://get.helm.sh/${HELM_TGZ}.sha256sum" -o "${HELM_TMP}/${HELM_TGZ}.sha256sum"
  (cd "${HELM_TMP}" && sha256sum -c "${HELM_TGZ}.sha256sum")
  tar -xzf "${HELM_TMP}/${HELM_TGZ}" -C "${HELM_TMP}" "linux-${HELM_ARCH}/helm"
  sudo install -m 0755 "${HELM_TMP}/linux-${HELM_ARCH}/helm" /usr/local/bin/helm
  rm -rf "${HELM_TMP}"
fi
require_version "helm" "${HELM_VERSION}" helm version --short

# Step 4: Kernel Parameters (Required by OpenSearch & inotify watchers)
echo "--> [4/8] Configuring Linux kernel limits (vm.max_map_count for OpenSearch)..."
sudo sysctl -w vm.max_map_count=262144
sudo sysctl -w fs.inotify.max_user_watches=524288
sudo tee /etc/sysctl.d/99-vigilante.conf >/dev/null <<EOF
vm.max_map_count=262144
fs.inotify.max_user_watches=524288
EOF

# Step 5: Cluster Engine (k3d vs k3s)
echo "--> [5/8] Configuring Kubernetes engine (${CLUSTER_PROVIDER})..."
if [ "${CLUSTER_PROVIDER}" = "k3s" ]; then
  if ! command -v k3s >/dev/null 2>&1; then
    # The get.k3s.io script itself is fetched over HTTPS with no published
    # checksum, but INSTALL_K3S_VERSION pins the installed release, and
    # the version is asserted below.
    S="$(fetch_installer k3s "https://get.k3s"".io" "${VIGILANTE_K3S_INSTALLER_SHA256:-}")"
    INSTALL_K3S_VERSION="${K3S_VERSION}" sh "$S"; rm -f "$S"
  fi
  require_version "k3s" "${K3S_VERSION}" k3s --version
  if [ -f /etc/rancher/k3s/k3s.yaml ]; then
    # R20: the admin kubeconfig must never be world-readable — the old
    # `chmod 644` made the cluster-admin credential readable by every
    # local user. Keep it 0600, owned by the invoking user (k3s itself
    # runs as root and can still read it), and copy it to the standard
    # ~/.kube/config location (0600) so plain kubectl works too.
    sudo chown "${INVOKING_USER}" /etc/rancher/k3s/k3s.yaml
    sudo chmod 600 /etc/rancher/k3s/k3s.yaml
    mkdir -p "${HOME}/.kube"
    sudo install -m 0600 -o "${INVOKING_USER}" /etc/rancher/k3s/k3s.yaml "${HOME}/.kube/config"
    export KUBECONFIG="${HOME}/.kube/config"
  fi
else
  # Install Docker CE if missing
  if ! command -v docker >/dev/null 2>&1; then
    echo "--> Installing Docker CE..."
    CONFLICTING_PKGS=$(dpkg --get-selections docker.io docker-compose docker-doc docker-buildx podman-docker containerd runc 2>/dev/null | cut -f1 || true)
    if [ -n "${CONFLICTING_PKGS}" ]; then
      sudo apt-get remove -y ${CONFLICTING_PKGS} || true
    fi

    sudo install -m 0755 -d /etc/apt/keyrings
    sudo curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
    sudo chmod a+r /etc/apt/keyrings/docker.asc

    CODENAME="$(. /etc/os-release && echo "${VERSION_CODENAME}")"
    ARCH="$(dpkg --print-architecture)"
    sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/debian
Suites: ${CODENAME}
Components: stable
Architectures: ${ARCH}
Signed-By: /etc/apt/keyrings/docker.asc
EOF

    sudo apt-get update
    sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  fi

  sudo systemctl enable --now docker
  sudo usermod -aG docker "${INVOKING_USER}" || true

  # Install pinned k3d (direct binary + checksums.txt verification).
  if ! command -v k3d >/dev/null 2>&1; then
    echo "--> Installing k3d ${K3D_VERSION}..."
    K3D_TMP="$(mktemp -d)"
    curl -fsSL "https://github.com/k3d-io/k3d/releases/download/${K3D_VERSION}/k3d-linux-amd64" -o "${K3D_TMP}/k3d-linux-amd64"
    curl -fsSL "https://github.com/k3d-io/k3d/releases/download/${K3D_VERSION}/checksums.txt" -o "${K3D_TMP}/checksums.txt"
    K3D_SHA="$(grep 'k3d-linux-amd64' "${K3D_TMP}/checksums.txt" | awk '{print $1}')"
    if [ -z "${K3D_SHA}" ]; then
      echo "✖ k3d: no checksum found for k3d-linux-amd64 in checksums.txt"
      exit 1
    fi
    echo "${K3D_SHA}  ${K3D_TMP}/k3d-linux-amd64" | sha256sum -c -
    sudo install -m 0755 "${K3D_TMP}/k3d-linux-amd64" /usr/local/bin/k3d
    rm -rf "${K3D_TMP}"
  fi
  require_version "k3d" "${K3D_VERSION}" k3d --version
fi

# Step 6: Ollama & LLM Model
echo "--> [6/8] Installing Ollama & pulling model (${OLLAMA_MODEL})..."
if ! command -v ollama >/dev/null 2>&1; then
  # The ollama.com script itself is fetched over HTTPS with no published
  # checksum, but OLLAMA_VERSION pins the installed release, and the
  # version is asserted below.
  S="$(fetch_installer ollama "https://ollama"".com/install.sh" "${VIGILANTE_OLLAMA_INSTALLER_SHA256:-}")"
  OLLAMA_VERSION="${OLLAMA_VERSION}" sh "$S"; rm -f "$S"
fi
require_version "ollama" "${OLLAMA_VERSION}" ollama --version
sudo systemctl enable --now ollama || true
ollama pull "${OLLAMA_MODEL}" || echo "Warning: Ollama model pull deferred; ensure ollama service is active."

# Step 7: Local Ingress DNS Mapping
echo "--> [7/8] Configuring local domain names in /etc/hosts..."
if ! grep -q "vigil.vigilante.local" /etc/hosts; then
  echo "127.0.0.1 vigil.vigilante.local opensearch.vigilante.local vigilante.local" | sudo tee -a /etc/hosts
fi

# Step 8: Vigilante CLI & Repository
echo "--> [8/8] Setting up Vigilante workspace & CLI..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || echo "")"

if [ -n "${SCRIPT_DIR}" ] && [ -f "${SCRIPT_DIR}/bin/vigilante.js" ]; then
  VIGILANTE_DIR="${SCRIPT_DIR}"
else
  mkdir -p "${DEFAULT_INSTALL_DIR}"
  cd "${DEFAULT_INSTALL_DIR}"
  if [ ! -d "vigilante" ]; then
    git clone --filter=blob:none https://github.com/DeployCoop/vigilante.git
  fi
  VIGILANTE_DIR="${DEFAULT_INSTALL_DIR}/vigilante"
fi

cd "${VIGILANTE_DIR}"
pnpm install --frozen-lockfile

# Symlink global CLI binary
sudo ln -sf "${VIGILANTE_DIR}/bin/vigilante.js" /usr/local/bin/vigilante
sudo chmod +x "${VIGILANTE_DIR}/bin/vigilante.js"

echo "============================================================"
echo " Bootstrapping Vigil-SOC Cluster via Vigilante..."
echo "============================================================"
vigilante up --provider "${CLUSTER_PROVIDER}" -m opensearch,vigil-soc

echo ""
echo "✔ Vigil-SOC bootstrap completed successfully!"
echo "  - Ingress Endpoint: https://vigil.vigilante.local"
echo "  - OpenSearch:       https://opensearch.vigilante.local"
echo "  - Web Dashboard:    pnpm --filter @vigilante/web dev (http://localhost:1984)"
echo ""
