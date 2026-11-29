#!/usr/bin/env bash
set -euo pipefail

# anydiff installer
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/ardikabs/anydiff/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/ardikabs/anydiff/main/install.sh | bash -s -- --version v0.1.0
#   ANYDIFF_INSTALL_DIR=/usr/local/bin curl -fsSL https://raw.githubusercontent.com/ardikabs/anydiff/main/install.sh | bash

REPO="${ANYDIFF_REPO:-ardikabs/anydiff}"
BINARY_NAME="anydiff"
VERSION="${ANYDIFF_VERSION:-latest}"
if [[ -n "${ANYDIFF_INSTALL_DIR:-}" ]]; then
  INSTALL_DIR="${ANYDIFF_INSTALL_DIR}"
elif [[ "$(id -u)" -eq 0 ]]; then
  INSTALL_DIR="/usr/local/bin"
else
  INSTALL_DIR="${HOME}/.local/bin"
fi
VERIFY_CHECKSUM=1
TMPDIR_WORK=""

cleanup() {
  if [[ -n "${TMPDIR_WORK:-}" && -d "${TMPDIR_WORK}" ]]; then
    rm -rf "${TMPDIR_WORK}"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Install anydiff static binary from GitHub Releases.

Usage:
  install.sh [options]

Options:
  -v, --version <tag>       Release tag to install (default: latest, e.g. v0.1.0)
  -d, --install-dir <dir>   Target installation directory (default: /usr/local/bin when root/sudo, else ~/.local/bin)
      --no-verify           Skip SHA-256 checksum verification
  -h, --help                Show this help message

Environment variables:
  ANYDIFF_VERSION           Same as --version
  ANYDIFF_INSTALL_DIR       Same as --install-dir
  ANYDIFF_REPO              GitHub repository in owner/name form (default: ardikabs/anydiff)
  GITHUB_TOKEN              Optional GitHub token for authenticated API requests
EOF
}

log() {
  printf '[anydiff] %s\n' "$*" >&2
}

warn() {
  printf '[anydiff] warning: %s\n' "$*" >&2
}

err() {
  printf '[anydiff] error: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -v|--version)
      [[ $# -ge 2 ]] || err "missing argument for $1"
      VERSION="$2"
      shift 2
      ;;
    -d|--install-dir)
      [[ $# -ge 2 ]] || err "missing argument for $1"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --no-verify)
      VERIFY_CHECKSUM=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      err "unknown option: $1 (use --help for usage)"
      ;;
  esac
done

detect_downloader() {
  if command -v curl >/dev/null 2>&1; then
    echo "curl"
  elif command -v wget >/dev/null 2>&1; then
    echo "wget"
  else
    err "either curl or wget is required to download ${BINARY_NAME}"
  fi
}

download_file() {
  local url="$1"
  local dest="$2"
  local dl="$3"

  if [[ "$dl" == "curl" ]]; then
    if [[ -n "${GITHUB_TOKEN:-}" ]]; then
      curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" -o "$dest" "$url"
    else
      curl -fsSL -o "$dest" "$url"
    fi
  else
    if [[ -n "${GITHUB_TOKEN:-}" ]]; then
      wget -q --header="Authorization: Bearer ${GITHUB_TOKEN}" -O "$dest" "$url"
    else
      wget -q -O "$dest" "$url"
    fi
  fi
}

resolve_latest_version() {
  local dl="$1"
  local tag=""

  # Prefer resolving the /releases/latest redirect to avoid GitHub API rate limits.
  if [[ "$dl" == "curl" ]]; then
    local effective_url=""
    effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
    if [[ "$effective_url" == */releases/tag/* ]]; then
      tag="${effective_url##*/releases/tag/}"
      tag="${tag%%\?*}"
    fi
  fi

  # Fallback to GitHub Releases API if redirect resolution did not yield a tag.
  if [[ -z "$tag" ]]; then
    local api_url="https://api.github.com/repos/${REPO}/releases/latest"
    local body=""
    if [[ "$dl" == "curl" ]]; then
      if [[ -n "${GITHUB_TOKEN:-}" ]]; then
        body="$(curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" "$api_url" || true)"
      else
        body="$(curl -fsSL -H "Accept: application/vnd.github+json" "$api_url" || true)"
      fi
    else
      if [[ -n "${GITHUB_TOKEN:-}" ]]; then
        body="$(wget -qO- --header="Authorization: Bearer ${GITHUB_TOKEN}" --header="Accept: application/vnd.github+json" "$api_url" || true)"
      else
        body="$(wget -qO- --header="Accept: application/vnd.github+json" "$api_url" || true)"
      fi
    fi
    tag="$(printf '%s\n' "$body" | sed -nE 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' | head -n 1)"
  fi

  [[ -n "$tag" ]] || err "failed to determine latest release version for ${REPO}; specify --version <tag> explicitly"
  printf '%s' "$tag"
}

detect_os() {
  local uname_s
  uname_s="$(uname -s)"
  case "$uname_s" in
    Darwin) echo "darwin" ;;
    Linux)  echo "linux" ;;
    *)
      err "unsupported operating system: ${uname_s} (supported: darwin, linux). You can build from source with: go install github.com/${REPO}/cmd/${BINARY_NAME}@latest"
      ;;
  esac
}

detect_arch() {
  local uname_m
  uname_m="$(uname -m)"
  case "$uname_m" in
    x86_64|amd64)  echo "amd64" ;;
    arm64|aarch64) echo "arm64" ;;
    *)
      err "unsupported architecture: ${uname_m} (supported: amd64, arm64). You can build from source with: go install github.com/${REPO}/cmd/${BINARY_NAME}@latest"
      ;;
  esac
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    return 1
  fi
}

main() {
  local dl os arch
  dl="$(detect_downloader)"
  os="$(detect_os)"
  arch="$(detect_arch)"

  if [[ "$VERSION" == "latest" ]]; then
    log "Resolving latest release from github.com/${REPO}..."
    VERSION="$(resolve_latest_version "$dl")"
  elif [[ "$VERSION" != v* ]]; then
    VERSION="v${VERSION}"
  fi

  local asset="${BINARY_NAME}-${os}-${arch}"
  local base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  local binary_url="${base_url}/${asset}"
  local checksums_url="${base_url}/checksums.txt"

  TMPDIR_WORK="$(mktemp -d)"

  local bin_path="${TMPDIR_WORK}/${asset}"
  log "Downloading ${BINARY_NAME} ${VERSION} (${os}/${arch})..."
  download_file "$binary_url" "$bin_path" "$dl" \
    || err "failed to download ${binary_url} (verify release ${VERSION} exists)"

  if [[ "$VERIFY_CHECKSUM" -eq 1 ]]; then
    local checksums_path="${TMPDIR_WORK}/checksums.txt"
    if download_file "$checksums_url" "$checksums_path" "$dl" 2>/dev/null; then
      local expected actual
      expected="$(awk -v target="$asset" '$2 == target || $2 == ("*" target) { print $1; exit }' "$checksums_path")"
      if [[ -z "$expected" ]]; then
        err "checksum entry for ${asset} not found in checksums.txt"
      fi
      if actual="$(compute_sha256 "$bin_path")"; then
        if [[ "$actual" != "$expected" ]]; then
          err "SHA-256 checksum mismatch for ${asset} (expected ${expected}, got ${actual})"
        fi
        log "Verified SHA-256 checksum."
      else
        warn "neither sha256sum nor shasum found; skipping checksum verification"
      fi
    else
      warn "checksums.txt not available for ${VERSION}; skipping checksum verification"
    fi
  fi

  chmod 0755 "$bin_path"
  if [[ "$os" == "darwin" ]] && command -v xattr >/dev/null 2>&1; then
    xattr -d com.apple.quarantine "$bin_path" 2>/dev/null || true
  fi

  local target="${INSTALL_DIR}/${BINARY_NAME}"
  if mkdir -p "$INSTALL_DIR" 2>/dev/null && [[ -w "$INSTALL_DIR" ]]; then
    mv -f "$bin_path" "$target"
  elif command -v sudo >/dev/null 2>&1; then
    log "Installing to ${INSTALL_DIR} (requires sudo)..."
    sudo mkdir -p "$INSTALL_DIR"
    sudo mv -f "$bin_path" "$target"
    sudo chmod 0755 "$target"
  else
    err "cannot write to ${INSTALL_DIR}; pass --install-dir <writable-dir> or set ANYDIFF_INSTALL_DIR"
  fi

  log "Installed ${BINARY_NAME} to ${target}"

  local installed_ver=""
  installed_ver="$("$target" --version 2>/dev/null || true)"
  if [[ -n "$installed_ver" ]]; then
    log "Verified binary: ${installed_ver}"
  fi

  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*)
      ;;
    *)
      warn "${INSTALL_DIR} is not in your PATH."
      printf '\nAdd it to your shell profile:\n'
      # shellcheck disable=SC2016
      printf '  export PATH="%s:$PATH"\n\n' "$INSTALL_DIR"
      ;;
  esac
}

main
