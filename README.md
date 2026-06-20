# 🏰 WatchTower

<div align="center">
  
**⚡ Automated Reconnaissance & Continuous Monitoring Platform ⚡**

*One command. Full reconnaissance. Zero database.*

</div>

---

## 🎯 What is WatchTower?

WatchTower is an **all-in-one reconnaissance pipeline** that takes a list of domains and automatically:

- 🔎 Discovers subdomains from **7 different sources**
- 🌍 Resolves DNS for all discovered assets  
- 🌐 Probes HTTP/HTTPS services with technology detection
- 📸 Takes **screenshots** of live web pages
- 🔌 **Port scans** all HTTP services
- 🔍 Runs **Nuclei vulnerability scans**
- 🔔 Sends **Telegram/Discord notifications** for new discoveries
- 📊 Provides a **beautiful web dashboard**

All with **zero database dependencies** — just JSON files.

---

## ⚡ Quick Start

```bash
# 1. Clone
git clone https://github.com/your-username/WatchTower.git
cd WatchTower

# 2. Install tools (one-time)
pip install flask requests playwright
playwright install chromium
# Install Go tools: subfinder, shuffledns, dnsx, httpx, nuclei, naabu

# 3. Add your target
echo '{"program_name":"MyTarget","scope":["example.com"],"ooscope":[]}' > programs/mytarget.json

# 4. RUN!
bash watch.sh
```

**That's it.** WatchTower does everything else.

---

## 🗂️ How It Works

```
programs/mytarget.json              ← You add your target here
        ↓
   watch.sh                         ← One command to rule them all
        ↓
┌───────────────────────────────────────────────────────┐
│  Step 1: Sync        → database/mytarget/program.json │
│  Step 2: Enum (7x)   → database/mytarget/enum-output/ │
│  Step 3: DNS         → database/mytarget/dns/         │
│  Step 4: HTTP        → database/mytarget/http/        │
│  Step 5: Port Scan   → database/mytarget/portscan/    │
│  Step 6: Screenshots → database/mytarget/screenshots/ │
│  Step 7: Nuclei      → database/mytarget/nuclei/      │
│  Step 8: Notify      → Telegram/Discord notifications │
└───────────────────────────────────────────────────────┘
```

---

## 📸 Dashboard Preview

```
🏰 WatchTower Command Center
─────────────────────────────────────────
📊  Programs: 1    🌐 Subdomains: 142    💡 Live: 23    📡 HTTP: 12    🔍 Findings: 5

┌─────────────────────────────────────────────────────────┐
│  📈 Growth Chart    │  🔍 Nuclei Severity    │  📊 Status Codes  │
│  [████████░░░░]     │  [🟡 Medium: 3]       │  [🟢 2xx: 8]     │
│                     │  [🟢 Low: 2]          │  [🟡 3xx: 3]     │
│                     │                       │  [🔴 4xx: 1]     │
└─────────────────────────────────────────────────────────┘
```

---

## 🛠️ Modules

| Module | Command | What it does |
|--------|---------|--------------|
| **Enum All** | `python3 enum/watch_enum_all.py` | Runs all 7 subdomain sources + merges results |
| **DNS All** | `python3 ns/watch_ns_all.py` | Resolves DNS for all discovered subdomains |
| **HTTP All** | `python3 http/watch_http_all.py` | Probes HTTP/HTTPS on live hosts |
| **Port Scan** | `python3 http/watch_portscan.py --all` | Scans 22 common ports on HTTP services |
| **Screenshots** | `python3 http/watch_screenshot.py --all` | Captures page screenshots via Playwright |
| **Nuclei Fresh** | `python3 nuclei/watch_nuclei_fresh.py` | Runs vulnerability scan on new/changed assets |
| **Notify** | `python3 notification/telegram.py` | Sends diff-based notifications |

---

## 🎨 Web Dashboard

```bash
python3 app.py
# → http://localhost:5000
```

| Page | What you see |
|------|-------------|
| 🏰 **Dashboard** | Overview stats + charts (growth, severity, status codes) |
| ⚙️ **Programs** | All targets with scope, sources, and counts |
| 🌐 **Subdomains** | Every discovered subdomain with source tracking |
| 💡 **Live Hosts** | DNS-resolved hosts with IPs |
| 🌿 **Fresh Live** | New live hosts in last 24 hours |
| 📡 **HTTP Assets** | All HTTP services with titles, tech, status codes + 📸 screenshots |
| ☘️ **Fresh HTTP** | New HTTP services in last 24 hours |
| 🔍 **Nuclei** | Vulnerability findings with severity badges |
| 🔌 **Port Scan** | Open ports with color-coded tags (HTTP/DB/Mail) |
| 📸 **Screenshots** | Visual gallery of all captured pages |
| 🔎 **Advanced Search** | Multi-filter across ALL data types |

---

## 🔔 Smart Notifications

WatchTower sends **Telegram/Discord notifications** for:

| Event | Emoji | Example |
|-------|-------|---------|
| New Subdomain | 🆕 | `api.example.com` found by subfinder |
| New Live Host | 💡 | `admin.example.com` → 1.2.3.4 |
| New HTTP Service | 🌐 | `api.example.com` [200] PHP/Nginx |
| Status Changed | 🔄 | `app.example.com` 200 → 500 |
| Nuclei Finding | 🔍 | `[MEDIUM] SQL Injection → api.example.com` |

**Never receives duplicate notifications** — tracks everything in `telegram-sent.json`.

---

## 📂 File-Based Architecture

```
database/mytarget/
├── program.json                    # Program config
├── enum-output/
│   ├── all-subdomains.json         # All subdomains with source tracking
│   ├── subfinder.json              # Subfinder scan history
│   ├── crtsh.json                  # CRT.sh scan history
│   └── ...                         # One file per source
├── dns/
│   ├── dns.json                    # DNS scan history
│   └── lives.json                  # Live hosts with IPs
├── http/
│   ├── httpx.json                  # HTTP scan history
│   └── lives-http.json             # HTTP services with tech stack
├── nuclei/
│   ├── nuclei.json                 # Scan history
│   ├── lives-nuclei.json           # Unique findings
│   └── fresh-tested-nuclei.json    # Skip tracking
├── portscan/
│   ├── portscan.json               # Scan history
│   ├── lives-portscan.json         # Open ports per host
│   └── fresh-tested-naabu.json     # Skip tracking
├── screenshots/                    # PNG files per host
├── notification/
│   └── telegram-sent.json          # Sent notification tracker
└── log/                            # Pipeline run logs
```

---

## 🚀 Pro Tips

**Cron automation:**
```bash
# Full pipeline every 6 hours
0 */6 * * * /path/to/WatchTower/watch.sh

# Quick vulnerability scan every hour
0 * * * * cd /path/to/WatchTower && python3 nuclei/watch_nuclei_fresh.py
```

**Telegram bot for remote control:**
```bash
nohup python3 notification/telegram_bot.py &
# Then send /status, /fresh, /subdomains mytarget to your bot
```

**Add multiple targets:**
```bash
echo '{"program_name":"Target2","scope":["other.com"],"ooscope":[]}' > programs/target2.json
bash watch.sh  # Both targets processed!
```

**Reset notifications:**
```bash
python3 notification/telegram.py --reset
```

---

## ⚙️ Requirements

```bash
# Python
pip install flask requests playwright
playwright install chromium

# Go (install via go install)
subfinder, shuffledns, dnsx, httpx, nuclei, naabu

# System
chromium-browser, massdns
```

## 📥 Download Wordlists

DNS brute-force requires wordlists (not included in repo due to size):

```bash
bash ns/brute-files/download-wordlists.sh
```

---

## ⚠️ Disclaimer

**Only use WatchTower on assets you own or have explicit permission to test.**

This tool is designed for legitimate security research, bug bounty programs, and authorized penetration testing. The authors assume no liability for misuse.

---

<div align="center">

**🏰 Built with passion for automation**

⭐ Star this repo if you find it useful!

</div>
```