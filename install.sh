#!/usr/bin/env bash
# NEXUS Installation Script
# Usage: curl -fsSL https://raw.githubusercontent.com/your-username/nexus/main/install.sh | bash
#
# Supports: Ubuntu 20.04+, Debian 11+, RHEL/Rocky/Alma 8+, Fedora 38+, Arch Linux

set -euo pipefail

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

NEXUS_VERSION="${NEXUS_VERSION:-latest}"
NEXUS_USER="nexus"
NEXUS_CONFIG_DIR="/etc/nexus"
NEXUS_DATA_DIR="/var/lib/nexus"
NEXUS_LOG_DIR="/var/log/nexus"
NEXUS_BIN="/usr/local/bin/nexus"

# ── Banner ────────────────────────────────────────────────────────────────────
echo -e "${BLUE}${BOLD}"
cat << 'EOF'
  _   _ _______  ___  _ _ ___
 | \ | | ____\ \/ / || | / __|
 |  \| |  _|  >  <| || | \__ \
 | |\  | |___/ /\ \ \__/ /___/
 |_| \_|_____/_/  \_\___/

 Autonomous IT Operations Daemon
 Zero Trust | E2E Encryption | MFA | Immutable Audit Logs
EOF
echo -e "${NC}"

info()    { echo -e "${GREEN}[✓]${NC} $1"; }
warn()    { echo -e "${YELLOW}[⚠]${NC} $1"; }
error()   { echo -e "${RED}[✗]${NC} $1"; exit 1; }
step()    { echo -e "\n${BLUE}${BOLD}──── $1 ────${NC}"; }

# ── Pre-flight checks ─────────────────────────────────────────────────────────
step "Pre-flight checks"

[[ $EUID -eq 0 ]] || error "This script must be run as root (sudo)"

command -v systemctl >/dev/null 2>&1 || error "systemd is required"
command -v curl >/dev/null 2>&1 || error "curl is required"

# Detect OS
if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    OS=$ID
    OS_VERSION=$VERSION_ID
    info "Detected OS: $PRETTY_NAME"
else
    error "Cannot detect OS"
fi

# Detect architecture
ARCH=$(uname -m)
case $ARCH in
    x86_64)  ARCH_SUFFIX="x86_64-unknown-linux-gnu" ;;
    aarch64) ARCH_SUFFIX="aarch64-unknown-linux-gnu" ;;
    *)       error "Unsupported architecture: $ARCH" ;;
esac

info "Architecture: $ARCH"

# ── Create system user ────────────────────────────────────────────────────────
step "Creating system user"

if ! id "$NEXUS_USER" &>/dev/null; then
    useradd --system \
            --no-create-home \
            --shell /sbin/nologin \
            --comment "NEXUS Daemon" \
            "$NEXUS_USER"
    info "Created user: $NEXUS_USER"
else
    info "User $NEXUS_USER already exists"
fi

# ── Create directories ────────────────────────────────────────────────────────
step "Creating directories"

for dir in "$NEXUS_CONFIG_DIR" "$NEXUS_DATA_DIR" "$NEXUS_LOG_DIR" \
           "$NEXUS_CONFIG_DIR/tls" "$NEXUS_CONFIG_DIR/keys" \
           "$NEXUS_CONFIG_DIR/playbooks" "/tmp/nexus-sandbox"; do
    mkdir -p "$dir"
    info "Created: $dir"
done

# Set permissions — principle of least privilege
chown -R "$NEXUS_USER:$NEXUS_USER" "$NEXUS_DATA_DIR" "$NEXUS_LOG_DIR"
chown -R root:"$NEXUS_USER" "$NEXUS_CONFIG_DIR"
chmod 750 "$NEXUS_CONFIG_DIR" "$NEXUS_CONFIG_DIR/tls" "$NEXUS_CONFIG_DIR/keys"
chmod 700 "$NEXUS_CONFIG_DIR/keys"
chmod 1777 "/tmp/nexus-sandbox"

# ── Download binary ───────────────────────────────────────────────────────────
step "Downloading NEXUS binary"

DOWNLOAD_URL="https://github.com/your-username/nexus/releases/download/${NEXUS_VERSION}/nexus-${ARCH_SUFFIX}"

if [[ "$NEXUS_VERSION" == "latest" ]]; then
    NEXUS_VERSION=$(curl -fsSL "https://api.github.com/repos/your-username/nexus/releases/latest" \
        | grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/')
    DOWNLOAD_URL="https://github.com/your-username/nexus/releases/download/${NEXUS_VERSION}/nexus-${ARCH_SUFFIX}"
fi

info "Downloading version: $NEXUS_VERSION"
curl -fsSL "$DOWNLOAD_URL" -o "$NEXUS_BIN"
curl -fsSL "${DOWNLOAD_URL}.sha256" -o "${NEXUS_BIN}.sha256"

# Verify checksum
info "Verifying checksum..."
cd /usr/local/bin
sha256sum -c "nexus.sha256" || error "Checksum verification failed — binary may be corrupted or tampered"
rm "${NEXUS_BIN}.sha256"

chmod 755 "$NEXUS_BIN"
chown root:root "$NEXUS_BIN"
info "Binary installed: $NEXUS_BIN"

# ── Generate TLS certificates ─────────────────────────────────────────────────
step "Generating TLS certificates (self-signed for initial setup)"

warn "Generating self-signed certificates — replace with CA-signed certs in production!"

openssl req -x509 -newkey rsa:4096 -sha256 -days 365 \
    -keyout "$NEXUS_CONFIG_DIR/tls/server.key" \
    -out "$NEXUS_CONFIG_DIR/tls/server.crt" \
    -subj "/CN=nexus-server/O=NEXUS/C=PT" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -nodes 2>/dev/null

cp "$NEXUS_CONFIG_DIR/tls/server.crt" "$NEXUS_CONFIG_DIR/tls/ca.crt"
chmod 600 "$NEXUS_CONFIG_DIR/tls/server.key"
chown -R root:"$NEXUS_USER" "$NEXUS_CONFIG_DIR/tls"
info "TLS certificates generated"

# ── Generate master encryption key ───────────────────────────────────────────
step "Generating master encryption key"

openssl rand -base64 32 > "$NEXUS_CONFIG_DIR/keys/master.key"
chmod 400 "$NEXUS_CONFIG_DIR/keys/master.key"
chown root:"$NEXUS_USER" "$NEXUS_CONFIG_DIR/keys/master.key"
info "Master key generated (AES-256)"

# ── Install configuration ─────────────────────────────────────────────────────
step "Installing configuration"

if [[ ! -f "$NEXUS_CONFIG_DIR/nexus.yaml" ]]; then
    curl -fsSL "https://raw.githubusercontent.com/your-username/nexus/main/config/nexus.yaml" \
        -o "$NEXUS_CONFIG_DIR/nexus.yaml"
    chown root:"$NEXUS_USER" "$NEXUS_CONFIG_DIR/nexus.yaml"
    chmod 640 "$NEXUS_CONFIG_DIR/nexus.yaml"
    info "Configuration installed"
else
    warn "Config already exists — skipping (backup at nexus.yaml.bak)"
    cp "$NEXUS_CONFIG_DIR/nexus.yaml" "$NEXUS_CONFIG_DIR/nexus.yaml.bak"
fi

# ── Install systemd service ───────────────────────────────────────────────────
step "Installing systemd service"

curl -fsSL "https://raw.githubusercontent.com/your-username/nexus/main/systemd/nexus.service" \
    -o /etc/systemd/system/nexus.service

systemctl daemon-reload
systemctl enable nexus
info "Service enabled (will start on boot)"

# ── Validate installation ─────────────────────────────────────────────────────
step "Validating installation"

$NEXUS_BIN --config "$NEXUS_CONFIG_DIR/nexus.yaml" --validate \
    && info "Configuration validated successfully" \
    || error "Configuration validation failed"

# ── Start NEXUS ───────────────────────────────────────────────────────────────
step "Starting NEXUS"

systemctl start nexus
sleep 2

if systemctl is-active --quiet nexus; then
    info "NEXUS is running!"
else
    error "NEXUS failed to start — check: journalctl -u nexus -n 50"
fi

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════════╗"
echo -e "║  ✅  NEXUS installed successfully! (${NEXUS_VERSION})      ║"
echo -e "╚══════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${BOLD}Next steps:${NC}"
echo -e "  1. Edit config:     ${BLUE}sudo nano /etc/nexus/nexus.yaml${NC}"
echo -e "  2. View logs:       ${BLUE}journalctl -u nexus -f${NC}"
echo -e "  3. Check status:    ${BLUE}systemctl status nexus${NC}"
echo -e "  4. Create first user: ${BLUE}nexus-cli user create --admin${NC}"
echo -e "  5. Setup MFA:       ${BLUE}nexus-cli mfa setup${NC}"
echo ""
echo -e "  ${YELLOW}⚠ Replace self-signed TLS certs before going to production!${NC}"
echo -e "  ${BLUE}https://github.com/your-username/nexus/docs/tls-setup.md${NC}"
echo ""
