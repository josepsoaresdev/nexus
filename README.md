# 🔥 NEXUS — Autonomous IT Operations Daemon

<p align="center">
  <img src="docs/assets/nexus-banner.png" alt="NEXUS" width="600"/>
</p>

<p align="center">
  <strong>The central nervous system for IT companies.</strong><br/>
  Autonomous incident detection, diagnosis & remediation — with enterprise-grade security.
</p>

<p align="center">
  <a href="#"><img src="https://img.shields.io/badge/version-0.1.0-blue?style=flat-square" alt="Version"/></a>
  <a href="#"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License"/></a>
  <a href="#"><img src="https://img.shields.io/badge/built_with-Rust-orange?style=flat-square" alt="Rust"/></a>
  <a href="#"><img src="https://img.shields.io/badge/security-Zero_Trust-red?style=flat-square" alt="Zero Trust"/></a>
  <a href="#"><img src="https://img.shields.io/badge/platform-Linux-yellow?style=flat-square" alt="Linux"/></a>
</p>

---

## The Problem

In any IT company, when a server goes down at 3 AM your team has to:

1. Get alerted by PagerDuty
2. Open Grafana to look at metrics
3. SSH manually to diagnose
4. Run Ansible/scripts by hand
5. Update Jira
6. Notify the team on Slack

**All manual. All slow. All error-prone.**

Each tool does one thing. None of them talk to each other intelligently.

## The Solution

NEXUS is a single Linux daemon that acts as your infrastructure's central nervous system:

```
Anomaly detected
       ↓
Self-diagnoses (logs, metrics, processes)
       ↓
Attempts auto-remediation via sandboxed playbooks
       ↓
If unsuccessful → escalates to human with full context
       ↓
Learns from resolution for next time
       ↓
Generates automatic post-incident report
```

All this as **one daemon**, with **no cloud dependency**, installable on any Linux server in seconds.

---

## Features

| Feature | Description |
|---------|-------------|
| 🧠 **Autonomous Detection** | Monitors CPU, memory, disk, services, ports, processes |
| 🔧 **Auto-Remediation** | Built-in and custom playbooks for common incidents |
| 🔐 **Zero Trust** | Every request authenticated, no implicit trust, ever |
| 🔒 **E2E Encryption** | AES-256-GCM for all sensitive data |
| 📱 **MFA Enforced** | TOTP-based (Google Authenticator compatible) |
| 📋 **Immutable Audit Logs** | Append-only with SHA-256 hash chain — tamper-evident |
| 📦 **Sandboxed Playbooks** | seccomp + Linux namespaces — no playbook can escape |
| 📟 **Smart Escalation** | Escalates to human with full context, not just an alert |
| 🔔 **Multi-channel Alerts** | Slack, Discord, Teams, Telegram, Email, PagerDuty |
| 📊 **REST API** | Full API with mTLS — integrate with anything |

---

## Quick Start

```bash
# Install NEXUS (one command)
curl -fsSL https://raw.githubusercontent.com/your-username/nexus/main/install.sh | sudo bash

# Check status
systemctl status nexus

# View live logs
journalctl -u nexus -f

# Create your first admin user
nexus-cli user create --username admin --admin

# Set up MFA
nexus-cli mfa setup --username admin
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                      NEXUS Daemon                       │
│                                                         │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  │
│  │  Monitoring  │  │   Core       │  │   Security   │  │
│  │  Collector   │─▶│   Engine     │◀─│   Zero Trust │  │
│  │  (metrics)   │  │  (detect +   │  │   MFA + E2E  │  │
│  └──────────────┘  │   remediate) │  └──────────────┘  │
│                    └──────┬───────┘                     │
│                           │                             │
│  ┌──────────────┐  ┌──────▼───────┐  ┌──────────────┐  │
│  │   Playbook   │  │   Audit      │  │   API        │  │
│  │   Executor   │  │   Logger     │  │   Server     │  │
│  │  (sandboxed) │  │ (immutable)  │  │   (mTLS)     │  │
│  └──────────────┘  └──────────────┘  └──────────────┘  │
└─────────────────────────────────────────────────────────┘
```

---

## Security

NEXUS was designed with security as the **foundation**, not an afterthought.

### Zero Trust Architecture
- Every API request requires a valid, unexpired identity token
- MFA is mandatory for all non-read-only operations
- No implicit trust based on network location

### End-to-End Encryption
- All sensitive data encrypted with AES-256-GCM
- Master keys rotated automatically every 90 days
- mTLS for all API communication

### Immutable Audit Logs
- Append-only SQLite database — no UPDATE or DELETE ever
- SHA-256 hash chain links every entry to the previous one
- Tampering with any entry breaks the entire chain instantly

### Sandboxed Playbook Execution
- seccomp syscall filtering — only whitelisted calls allowed
- Linux namespaces for filesystem isolation
- Resource limits: CPU, memory, time
- No network access by default

### systemd Hardening
- `NoNewPrivileges=true`
- `ProtectSystem=strict`
- `MemoryDenyWriteExecute=true`
- `SystemCallFilter=@system-service`
- Capability bounding set minimized

---

## Configuration

```yaml
# /etc/nexus/nexus.yaml

monitoring:
  interval_secs: 30
  watch_services:
    - nginx
    - postgresql
    - your-app

thresholds:
  cpu_critical: 90.0
  memory_critical: 95.0
  disk_critical: 90.0

notifications:
  webhook_url: "https://hooks.slack.com/..."
```

See [full configuration reference](docs/configuration.md).

---

## Custom Playbooks

Create your own remediation playbooks in YAML:

```yaml
# /etc/nexus/playbooks/restart-nginx.yaml
name: restart-nginx
description: Restart nginx and verify it's healthy
max_duration_secs: 60
requires_approval: false

steps:
  - name: Restart nginx
    action:
      type: restart_service
      service: nginx
    timeout_secs: 30
    on_failure: escalate

  - name: Verify nginx is up
    action:
      type: wait_for
      condition: service_active:nginx
      timeout_secs: 20
    timeout_secs: 25
    on_failure: escalate
```

---

## Installation

### Requirements
- Linux (kernel 4.4+)
- systemd
- x86_64 or aarch64

### From binary (recommended)
```bash
curl -fsSL https://raw.githubusercontent.com/your-username/nexus/main/install.sh | sudo bash
```

### From source
```bash
# Requires Rust 1.75+
git clone https://github.com/your-username/nexus
cd nexus
cargo build --release
sudo ./scripts/install-from-source.sh
```

### Package managers
```bash
# Arch Linux (AUR)
yay -S nexus-daemon

# Ubuntu/Debian (PPA)
sudo add-apt-repository ppa:your-username/nexus
sudo apt install nexus

# Fedora/RHEL (COPR)
sudo dnf copr enable your-username/nexus
sudo dnf install nexus
```

---

## Commands

```bash
# Service management
systemctl start|stop|restart|status nexus

# View logs
journalctl -u nexus -f
journalctl -u nexus --since "1 hour ago"

# CLI
nexus-cli user create --username admin --admin
nexus-cli mfa setup --username admin
nexus-cli incidents list --severity critical
nexus-cli audit verify           # Verify audit chain integrity
nexus-cli playbook run nginx-restart
nexus-cli config validate
```

---

## Roadmap

- [ ] Web dashboard (React)
- [ ] Machine learning anomaly detection
- [ ] Kubernetes operator
- [ ] Multi-node cluster mode
- [ ] Plugin system for custom detectors
- [ ] Terraform provider
- [ ] OpenTelemetry integration

---

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
git clone https://github.com/your-username/nexus
cd nexus
cargo test
cargo clippy
cargo fmt
```

---

## License

MIT — see [LICENSE](LICENSE)

---

<p align="center">
  Built with ❤️ and Rust — for the IT community
</p>
