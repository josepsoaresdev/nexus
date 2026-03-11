# 🔥 NEXUS — Daemon Autónomo de Operações IT

<p align="center">
  <strong>O sistema nervoso central para empresas de IT.</strong><br/>
  Deteta, diagnostica e resolve problemas de infraestrutura automaticamente — sem intervenção humana.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/versão-0.1.0-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/licença-MIT-green?style=flat-square"/>
  <img src="https://img.shields.io/badge/feito_com-Rust-orange?style=flat-square"/>
  <img src="https://img.shields.io/badge/segurança-Zero_Trust-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/plataforma-Linux-yellow?style=flat-square"/>
</p>

---

## 💡 O que é o NEXUS?

Imagina que tens servidores Linux na tua empresa. Às **3 da manhã** um servidor cai.

**Sem o NEXUS** — alguém acorda, faz SSH, descobre o problema, resolve manualmente. Downtime: 1-2 horas.

**Com o NEXUS** — o problema é detetado em 30 segundos, resolvido automaticamente. Downtime: 30 segundos.

```
Problema detetado
       ↓
NEXUS diagnostica sozinho
       ↓
Tenta resolver automaticamente
       ↓
Se resolver → avisa no Slack/Discord
Se não resolver → chama o humano com toda a informação pronta
```

---

## 🔐 Segurança

| Camada | Descrição |
|--------|-----------|
| **Zero Trust** | Cada pedido é autenticado. Sem confiança implícita. |
| **AES-256-GCM** | Todos os dados encriptados com cifra militar. |
| **MFA (TOTP)** | Autenticação de dois fatores. Compatível com Google Authenticator. |
| **Audit Logs** | Registos imutáveis com cadeia SHA-256. Impossível de adulterar. |
| **Sandboxing** | Scripts correm em ambiente isolado com seccomp + namespaces Linux. |

---

## ⚡ Instalação — Copia e Cola

### Passo 1 — Instalar dependências

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y git gcc build-essential openssl pkg-config libssl-dev
```

### Passo 2 — Instalar Rust

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
```

> Quando perguntar opções, carrega **Enter** (instalação padrão).

### Passo 3 — Clonar e compilar

```bash
git clone https://github.com/josepsoaresdev/nexus
cd nexus
cargo build --release
```

> ⏳ A primeira compilação demora 5-15 minutos. É normal!

### Passo 4 — Criar utilizador do sistema

```bash
sudo useradd --system --no-create-home --shell /sbin/nologin nexus
```

### Passo 5 — Criar pastas

```bash
sudo mkdir -p /etc/nexus/tls /etc/nexus/keys /etc/nexus/playbooks
sudo mkdir -p /var/lib/nexus /var/log/nexus /tmp/nexus-sandbox
sudo chown -R nexus:nexus /var/lib/nexus /var/log/nexus
sudo chown -R root:nexus /etc/nexus
sudo chmod 750 /etc/nexus /etc/nexus/tls /etc/nexus/keys
sudo chmod 700 /etc/nexus/keys
sudo chmod 1777 /tmp/nexus-sandbox
```

### Passo 6 — Instalar o binário

```bash
sudo cp target/release/nexus /usr/local/bin/nexus
sudo chmod 755 /usr/local/bin/nexus
sudo chown root:root /usr/local/bin/nexus
```

### Passo 7 — Instalar configuração e serviço

```bash
sudo cp config/nexus.yaml /etc/nexus/nexus.yaml
sudo chown root:nexus /etc/nexus/nexus.yaml
sudo chmod 640 /etc/nexus/nexus.yaml

sudo cp systemd/nexus.service /etc/systemd/system/nexus.service
sudo systemctl daemon-reload
sudo systemctl enable nexus
sudo systemctl start nexus
```

### ✅ Verificar que está a funcionar

```bash
sudo systemctl status nexus
```

Deves ver **active (running)** a verde. O NEXUS está a monitorizar o teu servidor! 🎉

---

## ⚙️ Configuração

O ficheiro de configuração fica em `/etc/nexus/nexus.yaml`.

Para editar:
```bash
sudo nano /etc/nexus/nexus.yaml
```

Após qualquer alteração, reinicia o NEXUS:
```bash
sudo systemctl restart nexus
```

---

### Adicionar serviços a monitorizar

```yaml
monitoring:
  interval_secs: 30       # Verificar a cada 30 segundos
  watch_services:
    - nginx               # Adiciona aqui os teus serviços
    - postgresql
    - redis
    - docker
    - meu-servico         # O teu serviço personalizado
```

---

### Configurar limites de alertas

```yaml
thresholds:
  cpu_warn: 75.0          # Alerta WARNING acima de 75%
  cpu_critical: 90.0      # Alerta CRITICAL acima de 90%
  memory_warn: 80.0
  memory_critical: 95.0
  disk_warn: 80.0
  disk_critical: 90.0
```

---

### Configurar notificações (Slack, Discord, Teams...)

```yaml
notifications:
  # Slack
  webhook_url: "https://hooks.slack.com/services/XXX/YYY/ZZZ"

  # Discord
  # webhook_url: "https://discord.com/api/webhooks/XXX/YYY"

  # Microsoft Teams
  # webhook_url: "https://xxx.webhook.office.com/webhookb2/..."
```

---

## 🤖 Playbooks — Remediação Automática

Os Playbooks são receitas de resolução automática. O NEXUS já vem com estes incluídos:

| Playbook | Quando é executado |
|----------|-------------------|
| `service-restart` | Quando um serviço monitorizado cai |
| `cpu-throttle` | CPU acima do limite crítico |
| `memory-cleanup` | RAM acima do limite crítico |
| `disk-cleanup` | Disco acima do limite crítico |
| `process-restart` | Quando um processo crasha |

### Criar o teu próprio Playbook

Cria um ficheiro em `/etc/nexus/playbooks/meu-playbook.yaml`:

```yaml
name: reiniciar-minha-app
description: Reinicia a minha aplicação automaticamente
max_duration_secs: 120
requires_approval: false

steps:
  - name: Reiniciar o serviço
    action:
      type: restart_service
      service: minha-app
    timeout_secs: 30
    on_failure: escalate    # escalate | abort | continue

  - name: Verificar que arrancou
    action:
      type: wait_for
      condition: service_active:minha-app
      timeout_secs: 20
    timeout_secs: 25
    on_failure: escalate

  - name: Notificar equipa
    action:
      type: notify
      message: "minha-app reiniciada com sucesso pelo NEXUS"
      channels: [ops-alerts]
    timeout_secs: 5
    on_failure: continue
```

---

## 🛠️ Comandos Úteis

```bash
# Ver estado do NEXUS
sudo systemctl status nexus

# Iniciar / Parar / Reiniciar
sudo systemctl start nexus
sudo systemctl stop nexus
sudo systemctl restart nexus

# Ver logs em tempo real
journalctl -u nexus -f

# Ver os últimos 50 logs
journalctl -u nexus -n 50

# Ver apenas erros
journalctl -u nexus -p err

# Validar configuração antes de reiniciar
nexus --config /etc/nexus/nexus.yaml --validate
```

---

## 🔄 Atualizar o NEXUS

```bash
cd ~/nexus
git pull origin main
cargo build --release
sudo systemctl stop nexus
sudo cp target/release/nexus /usr/local/bin/nexus
sudo systemctl start nexus
```

---

## 🗑️ Desinstalar

```bash
sudo systemctl stop nexus
sudo systemctl disable nexus
sudo rm /etc/systemd/system/nexus.service
sudo systemctl daemon-reload
sudo rm /usr/local/bin/nexus
sudo rm -rf /etc/nexus /var/lib/nexus /var/log/nexus
sudo userdel nexus
```

---

## 📂 Ficheiros Importantes

| Caminho | Para que serve |
|---------|---------------|
| `/etc/nexus/nexus.yaml` | Configuração principal |
| `/etc/nexus/playbooks/` | Os teus playbooks personalizados |
| `/var/lib/nexus/audit.db` | Audit logs imutáveis |
| `/var/log/nexus/` | Logs do sistema |
| `/usr/local/bin/nexus` | Binário do NEXUS |

---

## 🐛 Problemas Comuns

| Problema | Solução |
|----------|---------|
| `Permission denied` | `sudo chown -R nexus:nexus /var/lib/nexus` |
| `Config file not found` | `ls -la /etc/nexus/nexus.yaml` |
| `Port already in use` | Muda `api.port` no nexus.yaml |
| Serviço não arranca | `journalctl -u nexus -n 50 -p err` |
| Erro na compilação | `sudo apt install -y gcc build-essential` |

---

## 🤝 Contribuir

Contribuições são bem-vindas!

```bash
git clone https://github.com/josepsoaresdev/nexus
cd nexus
cargo test
cargo clippy
cargo fmt
```

Abre um Pull Request com as tuas alterações. 🙏

---

## 📄 Licença

MIT — Livre para usar, modificar e distribuir.

---

<p align="center">
  Feito com ❤️ e Rust — para a comunidade IT
  <br/>
  <strong>josepsoaresdev</strong>
</p>
