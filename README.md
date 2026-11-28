<div align="center">
  <img src="glycon/static/images/glycon2.png" alt="Glycon Logo" width="200"/>
  <h1>🛡️ Glycon — C2 Framework</h1>
  <p><em>Modular Command &amp; Control Framework for Authorized Red Team Operations and Pentesting</em></p>
</div>

---

## 📋 Table of Contents
- [🚀 Quick Start](#-quick-start)
- [⚙️ Installation & Setup](#️-installation--setup)
- [🎯 Command Line Options & Usage](#-command-line-options--usage)
- [📚 Features](#-features)
- [⌨️ Terminal `#` Shortcuts](#️-terminal--shortcuts)
- [🔄 Version History](#-version-history)
- [📄 License](#-license)

---

## 🚀 Quick Start

### Prerequisites
- **Python 3.11+** (with `venv` support)
- **Node.js / npm** *(optional, only required if rebuilding local Tailwind CSS)*
- **Docker** *(optional, only required for Donut shellcode generation)*

### One-Command Bootstrap & Launch
`run.py` automatically creates and manages the local Python virtual environment (`./venv`), verifies and installs dependencies from `requirements.txt`, and launches an interactive setup and SSL/TLS configuration menu:

```bash
git clone https://github.com/4ndr34z/glycon.git
cd glycon

# Launch with automatic venv bootstrap and interactive setup menu
python3 run.py
```

**Default Web UI Credentials:**
- 👤 **Username:** `admin`
- 🔑 **Password:** `password` *(can be changed in **Settings → Operator Password**)*

---

## ⚙️ Installation & Setup

### 1. Standard Installation (Automatic or Manual)

**Option A — Automatic Bootstrap (Recommended):**
```bash
python3 run.py
```
On first run, `run.py` will:
1. Create `./venv` if it does not exist.
2. Install/update packages from `requirements.txt` (tracked via SHA-256 hash).
3. Present an interactive menu to configure listener ports, Base URL, self-signed TLS certificates, or automated Let's Encrypt DNS-01 certificates.

**Option B — Manual Virtual Environment Setup:**
```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
python3 run.py --no-menu
```

### 2. SSL / TLS Certificate Setup
Glycon supports three SSL modes directly from `python3 run.py`:
1. **Self-Signed Certificate**: Automatically generated on startup (`cert.pem` & `key.pem`) or via `--gen-ssl --ssl-cn <domain_or_ip>`.
2. **Let's Encrypt (Certbot DNS-01)**: Built-in interactive provisioning supporting **Domeneshop, Cloudflare, DigitalOcean, AWS Route53, Hetzner, Linode, OVH, Gandi, Namecheap, Porkbun, GoDaddy, Google Cloud DNS, and Azure DNS** (including wildcard certificates).
3. **Reverse Proxy / HTTP-Only**: Run with `--no-ssl` behind Nginx/Caddy with `--base-url /secret-path`.

### 3. Local Tailwind CSS Build (Optional)
All UI assets are 100% self-hosted and offline-compatible (no external CDNs):
```bash
npm install
npm run build:css   # Minified production build -> glycon/static/css/tailwind.css
npm run watch:css   # Live watch mode during UI development
```

### 4. Donut Shellcode Generator (Optional)
For reflective `.exe`/`.dll` to shellcode conversion:
```bash
git clone https://github.com/TheWover/donut
cd donut
docker build -t donut .
```

---

## 🎯 Command Line Options & Usage

### Available CLI Flags (`run.py`)
| Flag | Description | Default |
|------|-------------|---------|
| *(no flags)* | Launch interactive setup & certificate management menu | Interactive |
| `--no-menu` | Skip interactive menu and start immediately using saved config | `false` |
| `--host IP` | Bind IP address for HTTP/HTTPS listeners | `0.0.0.0` |
| `--http-port PORT` | Port for HTTP server | `5555` |
| `--https-port PORT` | Port for HTTPS server | `443` |
| `--no-ssl` | Disable HTTPS listener and run HTTP only | `false` |
| `--gen-ssl` | Generate a new self-signed SSL certificate (`cert.pem` & `key.pem`) | `false` |
| `--ssl-cn NAME` | Common Name (FQDN or IP) for self-signed SSL certificate | `localhost` |
| `--base-url PATH` | Base URL path prefix or full URL (e.g. `/c2` or `https://c2.example.com/c2`) | `""` |

### Common Launch Examples
```bash
# Interactive setup menu (configure ports, SSL, Let's Encrypt, Base URL)
python3 run.py

# Headless start using saved settings (skip menu)
python3 run.py --no-menu

# Development mode (HTTP only on port 3000)
python3 run.py --no-menu --no-ssl --http-port 3000

# Generate new self-signed certificate for a specific IP/domain and start
python3 run.py --no-menu --gen-ssl --ssl-cn 10.10.14.5 --https-port 443 --http-port 5555

# Run behind a reverse proxy under a secret path prefix
python3 run.py --no-menu --no-ssl --http-port 5555 --base-url /tactical-panel
```

---

## 📚 Features

### Core C2 Capabilities
- 🖥️ **Cross-Platform Agents (Windows, Linux, macOS)** — Resilient Python agent supporting AES-CBC encrypted HTTP/S beaconing, automatic dependency resolution (PEP 668 & `--user` aware), multi-backend crypto (`pycryptodome`, `pycryptodomex`, `cryptography`), and lazy media module loading.
- 💻 **Real-Time WebSocket Terminal** — Interactive shell with live directory tracking, asynchronous background process monitoring, process termination (`Kill Process` / `Kill All`), and `#` tactical command shortcuts.
- 🖼️ **High-Performance Remote Desktop** — Real-time screen streaming over WebSockets with **Interactive Control Mode** (left/right/double-click, drag-and-drop, mouse wheel scrolling, direct keyboard capture, quick text sender, system hotkeys, multi-monitor switching, configurable FPS/Quality, and **Full Screen Mode**).
- 🐍 **Python Script Runner & Arsenal Integration** — Execute Python scripts **in-memory** (`exec`), as a **subprocess** (with output capture & timeout), or detached in the **background**. Includes one-click loader generation for tools in the **Arsenal** (`.exe`, `.bat`, `.ps1`, `.sh`, `.py`).
- 🌐 **VaporLink Reverse SOCKS5 Pivot Engine** — Built-in WebSocket-tunneled reverse SOCKS5 proxy with XOR stream obfuscation, token authentication, custom decoy web page (`uploads/vaporlink_www/index.html`), and per-agent pivot control from the UI or `#socks` terminal command.
- 🧰 **Arsenal Payload Repository** — Upload, manage, and stage offensive tools and scripts (`/uploads/arsenal`) with auto-generated in-memory Python loaders for both Windows (PE reflective/temp loader, Batch, PowerShell) and Linux/macOS (Bash/sh and binary loaders).

### Harvesting, Surveillance & Post-Exploitation
- 🍪 **Cross-Platform Browser Cookie Stealer** — Extracts persistent and session cookies (including active Firefox `mozLz4` sessionstore recovery) in Muncher/WebExtension-compatible JSON format.
- 🔑 **Credential, History & WiFi Harvester** — Extracts saved browser logins, browsing history, credit cards, and saved WiFi profiles.
- 📸 **Screenshot & Webcam Surveillance** — On-demand or periodic check-in screenshot capture (with macOS `screencapture` fallback) and OpenCV webcam snapshots (`DShow`/`MSMF`, `V4L2`, `AVFoundation`).
- 🎙️ **Microphone Audio Capture** — Record ambient audio clips (`.wav`) from the target's default microphone for a configurable duration (`#captureaudio [seconds]`) with built-in browser playback.
- ⌨️ **Live Keylogger** — Asynchronous keystroke capture streamed to the C2 over WebSockets.
- ⚡ **Privilege Escalation & Lateral User Spawning (Windows)** — Elevate to `NT AUTHORITY\SYSTEM` (`#getsystem`), trigger stealth UAC loops (`#uacloop`), or spawn agents into another active user's session (`#spawnas <user>`).
- 💉 **Donut Shellcode & Process Injection** — Convert `.exe`/`.dll` payloads or raw shellcode and execute reflectively.
- 🎭 **Ransomware Simulation (`#fakeransom` / `#clearransom`)** — Full-screen lock screen simulation with countdown timer and `explorer.exe` lockdown/recovery for tabletop and red team demonstrations.

### Security & Operational Guardrails
- 🎨 **100% Local Tailwind CSS UI** — Modern dark tactical interface with zero external CDN or Bootstrap dependencies.
- 🛡️ **IP Whitelisting & Operator Management** — Restrict C2 web/API access by IP/CIDR and manage operator credentials and database resets directly from **Settings**.
- ⏰ **Killdate & Self-Destruct** — Scheduled killdate enforcement and instant self-destruct / persistence cleanup.

---

## ⌨️ Terminal `#` Shortcuts

Type `#help` inside any agent's interactive terminal to access built-in C2 task shortcuts:

| Command | Description |
|---------|-------------|
| `#help` | Display all available terminal shortcuts |
| `#ps` | List running processes with high-value migration/injection targets highlighted |
| `#who` | List user accounts on the target machine with `[Active]` session status |
| `#python [code]` | Open the Python Script Runner modal or execute inline Python directly in memory |
| `#socks [start\|stop\|status]` | Start, stop, or check the VaporLink reverse SOCKS5 pivot on the current agent |
| `#upload` | Open local file picker to upload a file to the agent's current working directory |
| `#exfiltrate <path>` | Exfiltrate a file from the agent directly to the C2 Loot vault |
| `#screenshot` | Capture an immediate screenshot from the agent |
| `#webshot` | Capture a snapshot from the agent's webcam |
| `#captureaudio [sec]` | Record microphone audio for `[sec]` seconds (default: `15`) |
| `#creds` | Harvest browser credentials, browsing history, and saved WiFi passwords |
| `#cookies` | Steal browser cookies across profiles (Chrome, Edge, Firefox) |
| `#keylogger` / `#nokeylogger` | Start or stop real-time keystroke logging |
| `#getsystem` | Elevate administrative Windows agent to `NT AUTHORITY\SYSTEM` |
| `#spawnas <user>` | Spawn a new headless agent under a specified active Windows user session |
| `#uacloop` | Prompt UAC in a loop until accepted to spawn an elevated agent |
| `#fakeransom` / `#clearransom` | Deploy or clean up the full-screen ransomware simulation |

---

## 🔄 Version History

### Version 2.1.x (Current)
- 🐧🍎 **Linux & macOS Agent Hardening**: Decoupled core vs. optional imports, added PEP 668-aware package installation with timeouts, multi-backend AES encryption (`pycryptodome`/`cryptography`), lazy loading for heavy media modules (`cv2`, `scipy`, `sounddevice`), cross-platform browser paths, and macOS `screencapture`/`AVFoundation` support.
- 🖥️ **High-Performance Remote Desktop & Fullscreen**: Fixed live mouse/keyboard event forwarding, added multi-monitor coordinate mapping, interactive control mode, and a dedicated Full Screen viewport toggle.
- 🐍 **Python Script Runner & Shell Arsenal Loaders**: Added in-memory, subprocess, and background Python execution modes plus automated Arsenal loader scripts for `.sh`, `.py`, `.exe`, `.bat`, and `.ps1`.
- 🌐 **VaporLink Reverse SOCKS5 Pivot**: Integrated WebSocket reverse SOCKS5 proxy manager with `#socks` terminal shortcut and decoy web server.
- 🔒 **Interactive Bootstrap & Certbot DNS-01**: `run.py` now bootstraps `./venv` automatically and provides an interactive setup menu with 13 DNS providers for Let's Encrypt certificates.
- 🎨 **Local Tailwind CSS UI**: Complete redesign to a 100% self-hosted Tailwind CSS tactical interface with cleaner task output modals.

### Version 2.1
- 🎭 **User Masquerading**: Added `#spawnas <user>` to spawn a new agent process under a different user's context.
- 🥷 **Stealth Elevation**: Updated `#getsystem` and `#spawnas` to utilize `pythonw.exe` for headless background execution.

### Version 2.0
- ⚡ **Privilege Escalation**: Added `#getsystem` to elevate administrative agents to `NT AUTHORITY\SYSTEM`.
- 🎭 **Ransomware Module**: Added `#fakeransom` and `#clearransom` commands.
- 📝 **In-Memory Python**: Added `execute_python` task type.

### Version 1.9
- ⌨️ **Enhanced Terminal**: Added `#` shortcuts for C2 tasks, interactive `#upload`, `#exfiltrate`, and Firefox `mozLz4` session cookie recovery.

### Version 1.0 – 1.5.3
- Initial C2 framework, WebSocket terminal, cookie stealer, Donut shellcode integration, dual HTTP/HTTPS server support, IP whitelisting, Remote Desktop prototype, and webcam capture.

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

<div align="center">
  <p><strong>⚠️ Disclaimer:</strong> This tool is developed strictly for educational purposes and authorized security testing / red team engagements. Use responsibly and in compliance with all applicable laws.</p>
</div>
