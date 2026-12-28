#!/bin/sh
set -eu

REPO="ShadyyJoestar/RunCard"
BIN_NAME="runcard"
VERSION="${RUNCARD_VERSION:-latest}"
INSTALL_DIR="${RUNCARD_INSTALL_DIR:-$HOME/.local/bin}"

OS_RAW="$(uname -s)"
case "$OS_RAW" in
  Linux*)  OS="linux" ;;
  Darwin*) OS="darwin" ;;
  *)
    echo "Error: Unsupported OS '$OS_RAW'. For Windows, use scripts/install.ps1." >&2
    exit 1
    ;;
esac

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64)  ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "Error: Unsupported architecture '$ARCH_RAW'. Supported: amd64, arm64." >&2
    exit 1
    ;;
esac

ASSET_NAME="runcard-${OS}-${ARCH}"

if [ -z "$VERSION" ] || [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
  DISPLAY_VER="latest"
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *)  TAG="v${VERSION}" ;;
  esac
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
  DISPLAY_VER="$TAG"
fi

download_file() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    echo "Error: Neither 'curl' nor 'wget' is available." >&2
    exit 1
  fi
}

calc_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{print tolower($NF)}'
  else
    echo "Error: No SHA256 tool found (need sha256sum, shasum, or openssl)." >&2
    exit 1
  fi
}

TMP_DIR="$(mktemp -d)"
TMP_INSTALL=""
cleanup() {
  rm -rf "$TMP_DIR"
  if [ -n "$TMP_INSTALL" ] && [ -e "$TMP_INSTALL" ]; then
    rm -f "$TMP_INSTALL"
  fi
}
trap cleanup EXIT INT TERM

echo "Downloading RunCard (${DISPLAY_VER}) for ${OS}/${ARCH}..."
download_file "${BASE_URL}/${ASSET_NAME}" "${TMP_DIR}/${ASSET_NAME}"

echo "Downloading SHA256 checksums..."
download_file "${BASE_URL}/checksums.txt" "${TMP_DIR}/checksums.txt"

EXPECTED="$(awk -v name="$ASSET_NAME" '{
  f = $2
  sub(/^\*/, "", f)
  sub(/^\.\//, "", f)
  if (f == name) {
    print tolower($1)
    exit
  }
}' "${TMP_DIR}/checksums.txt")"

if [ -z "$EXPECTED" ]; then
  echo "Error: Could not find SHA256 entry for '${ASSET_NAME}' in checksums.txt." >&2
  exit 1
fi

ACTUAL="$(calc_sha256 "${TMP_DIR}/${ASSET_NAME}")"
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "Error: SHA256 checksum mismatch for '${ASSET_NAME}'!" >&2
  echo "  Expected: $EXPECTED" >&2
  echo "  Got:      $ACTUAL" >&2
  exit 1
fi
echo "Checksum verified (SHA256 OK)."

mkdir -p "$INSTALL_DIR"
TMP_INSTALL="${INSTALL_DIR}/.${BIN_NAME}.tmp.$$"
cp "${TMP_DIR}/${ASSET_NAME}" "$TMP_INSTALL"
chmod +x "$TMP_INSTALL"
mv -f "$TMP_INSTALL" "${INSTALL_DIR}/${BIN_NAME}"
TMP_INSTALL=""

echo "RunCard installed to: ${INSTALL_DIR}/${BIN_NAME}"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: '${INSTALL_DIR}' is not in your PATH yet."
    echo "Add this line to your shell profile (~/.bashrc, ~/.zshrc, etc.):"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo "Verify with: runcard --version"