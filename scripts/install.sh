#!/bin/bash
# scripts/install.sh
set -euo pipefail

install_mcp_proxy() {
    GITHUB_REPO="TheAICompanyLabs/mcp-proxy-open-source"
    APP_NAME="mcp-proxy"
    INSTALL_DIR="${RCF_INSTALL_DIR:-/usr/local/bin}"

    echo "Installing Universal MCP Proxy..."

    OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
    ARCH="$(uname -m)"

    if [ "$ARCH" = "x86_64" ]; then
        ARCH="amd64"
    elif [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
        ARCH="arm64"
    else
        echo "Unsupported architecture: ${ARCH}" >&2
        exit 1
    fi

    VERSION="${RCF_VERSION:-}"
    if [ -z "$VERSION" ]; then
        VERSION=$(curl -fsSL -H "User-Agent: curl" "https://api.github.com/repos/${GITHUB_REPO}/releases/latest" | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/')
    fi

    if [ -z "$VERSION" ]; then
        echo "Failed to resolve release version." >&2
        exit 1
    fi

    FILE_NAME="${APP_NAME}-${OS}-${ARCH}.tar.gz"
    BASE_URL="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}"
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT

    echo " -> Downloading ${VERSION} (${FILE_NAME}) and SHA256SUMS.txt..."
    curl -fsSL -o "${TMP_DIR}/${FILE_NAME}" "${BASE_URL}/${FILE_NAME}"
    curl -fsSL -o "${TMP_DIR}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt"

    echo " -> Verifying SHA-256 integrity..."
    EXPECTED_SHA=$(awk -v f="${FILE_NAME}" '$2 == f { print $1 }' "${TMP_DIR}/SHA256SUMS.txt")
    if [ -z "$EXPECTED_SHA" ]; then
        echo "Checksum entry missing for ${FILE_NAME} in SHA256SUMS.txt (fail-closed)." >&2
        exit 1
    fi

    if command -v shasum >/dev/null 2>&1; then
        ACTUAL_SHA=$(shasum -a 256 "${TMP_DIR}/${FILE_NAME}" | awk '{ print $1 }')
    elif command -v sha256sum >/dev/null 2>&1; then
        ACTUAL_SHA=$(sha256sum "${TMP_DIR}/${FILE_NAME}" | awk '{ print $1 }')
    else
        echo "Neither shasum nor sha256sum found; refusing unverified install (fail-closed)." >&2
        exit 1
    fi

    if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
        echo "SHA-256 verification FAILED for ${FILE_NAME} (got ${ACTUAL_SHA}, expected ${EXPECTED_SHA})." >&2
        exit 1
    fi
    echo " -> SHA-256 verified OK (${ACTUAL_SHA})"

    tar -xzf "${TMP_DIR}/${FILE_NAME}" -C "${TMP_DIR}"
    chmod +x "${TMP_DIR}/${APP_NAME}-${OS}-${ARCH}"

    mkdir -p "${INSTALL_DIR}" 2>/dev/null || true
    if [ -w "${INSTALL_DIR}" ]; then
        mv "${TMP_DIR}/${APP_NAME}-${OS}-${ARCH}" "${INSTALL_DIR}/${APP_NAME}"
    else
        echo " -> Installing to ${INSTALL_DIR} (may require sudo password)..."
        sudo mv "${TMP_DIR}/${APP_NAME}-${OS}-${ARCH}" "${INSTALL_DIR}/${APP_NAME}"
    fi

    echo "Installation complete! Installed ${VERSION} to ${INSTALL_DIR}/${APP_NAME}"
}

install_mcp_proxy
