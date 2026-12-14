#!/usr/bin/env bash
# Tabwire one-line binary installer (Apache-2.0):
#   curl -fsSL https://raw.githubusercontent.com/Orellius/tabwire/main/tools/install-release.sh | bash
#   (or: curl -fsSL https://tabwire.orellius.ai/install.sh | bash)
#
# Downloads the checksum-verified prebuilt Rust binary + unpacked Chromium extension from
# GitHub Releases (zero Rust or Bun toolchain required), installs to ~/.tabwire/bin/tabwire
# and ~/.tabwire/ext/chromium, symlinks ~/.local/bin/tabwire, and runs `tabwire setup`.
set -euo pipefail

REPO="${TABWIRE_REPO:-Orellius/tabwire}"
VERSION="${TABWIRE_VERSION:-latest}"
INSTALL_DIR="$HOME/.tabwire/bin"
LOCAL_BIN="$HOME/.local/bin"

if [[ ! "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "Invalid TABWIRE_REPO: ${REPO}" >&2
  exit 1
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}/${ARCH}" in
  Darwin/arm64)  TARGET="darwin-arm64" ;;
  Linux/x86_64)  TARGET="linux-x86_64" ;;
  *)
    echo "Unsupported prebuilt target: ${OS}/${ARCH}" >&2
    echo "Build from source instead: https://github.com/${REPO}#install" >&2
    exit 1
    ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required to download Tabwire." >&2
  exit 1
fi

if [[ "$VERSION" == "latest" ]]; then
  echo "==> Resolving latest Tabwire release from github.com/${REPO}..."
  EFFECTIVE_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  VERSION="${EFFECTIVE_URL##*/}"
  if [[ -z "$VERSION" || "$VERSION" == "latest" || "$VERSION" != v* ]]; then
    echo "Failed to resolve latest release tag from ${EFFECTIVE_URL}." >&2
    echo "Pass TABWIRE_VERSION=v0.6.1 explicitly if needed." >&2
    exit 1
  fi
fi

if [[ ! "$VERSION" =~ ^v[0-9A-Za-z._+-]+$ ]]; then
  echo "Invalid release version tag: ${VERSION}" >&2
  exit 1
fi

ARCHIVE="tabwire-${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "==> Downloading ${ARCHIVE} and SHA256SUMS.txt..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="${ARCHIVE}" '$2 == f || $2 == ("*" f) { print tolower($1); exit }' "${TMP_DIR}/SHA256SUMS.txt")"
if [[ ! "$EXPECTED_SHA" =~ ^[0-9a-f]{64}$ ]]; then
  echo "Valid SHA-256 entry for ${ARCHIVE} missing in SHA256SUMS.txt - aborting." >&2
  exit 1
fi

if command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "Neither shasum nor sha256sum is available for checksum verification." >&2
  exit 1
fi

if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
  echo "Checksum mismatch for ${ARCHIVE}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "==> Verified SHA-256 (${ACTUAL_SHA:0:12}...)"

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
if [[ -L "${TMP_DIR}/tabwire" || ! -f "${TMP_DIR}/tabwire" ]]; then
  echo "Unexpected archive layout: tabwire binary missing or symlink" >&2
  exit 1
fi
mkdir -p "$HOME/.tabwire" "$INSTALL_DIR" "$LOCAL_BIN"
chmod 700 "$HOME/.tabwire"
cp "${TMP_DIR}/tabwire" "${INSTALL_DIR}/tabwire.new"
chmod 755 "${INSTALL_DIR}/tabwire.new"
mv -f "${INSTALL_DIR}/tabwire.new" "${INSTALL_DIR}/tabwire"
ln -sf "${INSTALL_DIR}/tabwire" "${LOCAL_BIN}/tabwire"

if [[ ! -L "${TMP_DIR}/ext/chromium" && -d "${TMP_DIR}/ext/chromium" ]]; then
  EXT_PARENT="$HOME/.tabwire/ext"
  EXT_DIR="${EXT_PARENT}/chromium"
  mkdir -p "$EXT_PARENT"
  EXT_STAGE="$(mktemp -d "${EXT_PARENT}/.chromium.new.XXXXXX")"
  cp -RP "${TMP_DIR}/ext/chromium/." "${EXT_STAGE}/"
  EXT_OLD=""
  if [[ -e "$EXT_DIR" || -L "$EXT_DIR" ]]; then
    EXT_OLD="${EXT_PARENT}/.chromium.old.$$"
    rm -rf "$EXT_OLD"
    mv "$EXT_DIR" "$EXT_OLD"
  fi
  if mv "$EXT_STAGE" "$EXT_DIR"; then
    [[ -n "$EXT_OLD" ]] && rm -rf "$EXT_OLD"
    echo "==> Installed unpacked Chromium extension to ${EXT_DIR}"
  else
    [[ -n "$EXT_OLD" ]] && mv "$EXT_OLD" "$EXT_DIR" || true
    rm -rf "$EXT_STAGE"
    echo "Failed to install unpacked Chromium extension to ${EXT_DIR}" >&2
    exit 1
  fi
fi

echo "==> Running tabwire setup..."
"${INSTALL_DIR}/tabwire" setup "$@"

case ":${PATH}:" in
  *":${LOCAL_BIN}:"*) ;;
  *)
    echo ""
    echo "Tip: add ${LOCAL_BIN} to your PATH to invoke 'tabwire' directly:"
    echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
    ;;
esac
