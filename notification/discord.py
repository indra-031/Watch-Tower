#!/usr/bin/env python3
"""
WatchTower - Discord Notification Module (Diff-based)
Reads database JSON files, compares with last known state,
and sends notifications for new/changed items to Discord.

Usage:
  python3 discord.py              # Check & notify
  python3 discord.py --demo       # Send demo notifications
  python3 discord.py --reset      # Reset state
  python3 discord.py --test       # Test webhook connection
"""

import json, requests, sys
from datetime import datetime
from pathlib import Path

CONFIG_FILE = Path(__file__).resolve().parent / "config.json"
STATE_FILE = Path(__file__).resolve().parent / ".last_discord_state.json"
DATABASE_DIR = Path(__file__).resolve().parent.parent / "database"


# ==================== CONFIG ====================

def load_config():
    if not CONFIG_FILE.exists(): return {}
    try: return json.loads(CONFIG_FILE.read_text())
    except: return {}

def dc_cfg(): return load_config().get("discord", {})
def notify_cfg(): return load_config().get("notifications", {})
def enabled(): return dc_cfg().get("enabled", False)


# ==================== DISCORD SEND ====================

def send(text: str) -> bool:
    """Send message to Discord webhook."""
    if not enabled(): return False
    cfg = dc_cfg()
    webhook = cfg.get("webhook_url", "")
    if not webhook: return False

    if len(text) > 2000:
        text = text[:1997] + "..."

    try:
        r = requests.post(webhook, json={"content": text}, timeout=10)
        return r.status_code == 204
    except: return False

def esc(s): return str(s).replace("\\","\\\\").replace("`","\\`").replace("*","\\*").replace("_","\\_").replace("~","\\~") if s else ""
def now(): return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ==================== NOTIFICATION TEMPLATES ====================

def notify_new_subdomain(program, domain, subdomain, source, ts):
    if not notify_cfg().get("new_subdomain", True): return
    send(
        f"🆕 **New Subdomain!**\n\n"
        f"📦 **Program:** `{esc(program)}`\n"
        f"🌐 **Domain:** `{esc(domain)}`\n"
        f"🔗 **Subdomain:** `{esc(subdomain)}`\n"
        f"🏷️ **Source:** {esc(source)}\n"
        f"🕐 **Time:** {esc(ts)}"
    )

def notify_new_live_host(program, domain, host, ips, ts):
    if not notify_cfg().get("new_live_host", True): return
    send(
        f"💡 **New Live Host!**\n\n"
        f"📦 **Program:** `{esc(program)}`\n"
        f"🌐 **Domain:** `{esc(domain)}`\n"
        f"🔗 **Host:** `{esc(host)}`\n"
        f"📍 **IPs:** `{esc(', '.join(ips) if ips else 'N/A')}`\n"
        f"🕐 **Time:** {esc(ts)}"
    )

def notify_new_http(program, host, url, status, title, tech, ts):
    if not notify_cfg().get("new_http_service", True): return
    tech_str = ", ".join(tech[:5]) if tech else "N/A"
    if tech and len(tech) > 5: tech_str += f" +{len(tech)-5}"
    msg = (
        f"🌐 **New HTTP Service!**\n\n"
        f"📦 **Program:** `{esc(program)}`\n"
        f"🔗 **Host:** `{esc(host)}`\n"
        f"🔗 **URL:** {esc(url)}\n"
        f"📊 **Status:** {esc(status)}\n"
    )
    if title: msg += f"📝 **Title:** {esc(title)}\n"
    msg += f"⚙️ **Tech:** {esc(tech_str)}\n🕐 **Time:** {esc(ts)}"
    send(msg)

def notify_status_change(program, host, url, old_status, new_status, title, ts):
    if not notify_cfg().get("status_change", True): return
    def se(s):
        c=str(s); return "✅" if c.startswith("2") else "↪️" if c.startswith("3") else "⚠️" if c.startswith("4") else "❌" if c.startswith("5") else "❓"
    msg = (
        f"🔄 **Status Changed!**\n\n"
        f"📦 **Program:** `{esc(program)}`\n"
        f"🔗 **Host:** `{esc(host)}`\n"
        f"🌐 **URL:** {esc(url)}\n"
        f"{se(old_status)} **Old:** {esc(old_status)} → {se(new_status)} **New:** {esc(new_status)}\n"
    )
    if title: msg += f"📝 **Title:** {esc(title)}\n"
    msg += f"🕐 **Time:** {esc(ts)}"
    send(msg)

def notify_nuclei(program, name, severity, host, matched_at, template, description, ts):
    if not notify_cfg().get("nuclei_finding", True): return
    sev_emoji = {"critical":"🔴","high":"🟠","medium":"🟡","low":"🟢","info":"🔵"}
    emoji = sev_emoji.get(severity.lower(), "⚪")
    msg = (
        f"{emoji} **Nuclei — [{severity.upper()}]**\n\n"
        f"📦 **Program:** `{esc(program)}`\n"
        f"📋 **Name:** {esc(name)}\n"
        f"🔗 **Host:** `{esc(host)}`\n"
        f"🎯 **Matched:** {esc(matched_at)}\n"
        f"📝 **Template:** `{esc(template)}`\n"
    )
    if description:
        desc = description[:300] + ("..." if len(description)>300 else "")
        msg += f"📄 **Desc:** {esc(desc)}\n"
    msg += f"🕐 **Time:** {esc(ts)}"
    send(msg)

def notify_pipeline_start(program):
    if not notify_cfg().get("pipeline_start", False): return
    send(f"🚀 **Pipeline Started**\n\n📦 **Program:** `{esc(program)}`\n🕐 {now()}")

def notify_pipeline_complete(program, stats):
    if not notify_cfg().get("pipeline_complete", True): return
    msg = f"✅ **Pipeline Completed!**\n\n📦 **Program:** `{esc(program)}`\n\n📊 **Stats:**\n"
    for k,v in stats.items():
        msg += f"  • {esc(k)}: {v}\n"
    msg += f"\n🕐 {now()}"
    send(msg)


# ==================== STATE MANAGEMENT ====================

def load_state():
    if not STATE_FILE.exists(): return {}
    try: return json.loads(STATE_FILE.read_text())
    except: return {}

def save_state(state):
    STATE_FILE.write_text(json.dumps(state, indent=2, ensure_ascii=False))


# ==================== DIFF ENGINE ====================

def get_programs():
    if not DATABASE_DIR.exists(): return []
    return sorted([d.name for d in DATABASE_DIR.iterdir() if d.is_dir() and (d/"program.json").exists()])

def load_json(path):
    if not path.exists(): return {}
    try: return json.loads(path.read_text())
    except: return {}

def check_all():
    """Main function: check all programs for changes and notify."""
    if not enabled():
        print("⚠️ Discord disabled.")
        return

    old_state = load_state()
    new_state = {}
    total_notifications = 0
    stats = {"subdomains": 0, "lives": 0, "http": 0, "nuclei": 0, "new": 0}

    print(f"🔍 Checking for changes at {now()}...\n")

    for prog in get_programs():
        prog_dir = DATABASE_DIR / prog
        old_prog = old_state.get(prog, {})
        new_prog = {}

        # ---- SUBDOMAINS ----
        all_subs = load_json(prog_dir / "enum-output" / "all-subdomains.json")
        new_prog["subs"] = list(all_subs.keys())
        old_subs = set(old_prog.get("subs", []))
        current_subs = set(new_prog["subs"])
        stats["subdomains"] += len(current_subs)

        for sub in current_subs - old_subs:
            info = all_subs.get(sub, {})
            sources = info.get("sources", {})
            domain = list(sources.values())[0]["domain"] if sources else "unknown"
            source = list(sources.keys())[0] if sources else "unknown"
            ts = info.get("first_seen", now())
            notify_new_subdomain(prog, domain, sub, source, ts)
            total_notifications += 1
            stats["new"] += 1
            print(f"  🆕 Subdomain: {sub}")

        # ---- LIVE HOSTS ----
        lives = load_json(prog_dir / "dns" / "lives.json")
        new_prog["lives"] = list(lives.keys())
        stats["lives"] += len(new_prog["lives"])

        for host in set(new_prog["lives"]) - set(old_prog.get("lives", [])):
            info = lives.get(host, {})
            notify_new_live_host(prog, info.get("domain",""), host, info.get("ips",[]), info.get("last_seen", now()))
            total_notifications += 1
            stats["new"] += 1
            print(f"  💡 Live: {host}")

        # ---- HTTP SERVICES ----
        http_data = load_json(prog_dir / "http" / "lives-http.json")
        new_prog["http"] = {h: i.get("status_code","") for h,i in http_data.items()}
        old_http = old_prog.get("http", {})

        for host, info in http_data.items():
            if host not in old_http:
                notify_new_http(prog, host, info.get("url",""), info.get("status_code",""),
                               info.get("title",""), info.get("tech",[]), info.get("last_seen", now()))
                total_notifications += 1
                stats["new"] += 1
                print(f"  🌐 HTTP: {host} → {info.get('status_code','')}")
            elif old_http[host] != info.get("status_code",""):
                notify_status_change(prog, host, info.get("url",""), old_http[host],
                                    info.get("status_code",""), info.get("title",""), info.get("last_seen", now()))
                total_notifications += 1
                print(f"  🔄 Status: {host} {old_http[host]} → {info.get('status_code','')}")

        stats["http"] += len(http_data)

        # ---- NUCLEI ----
        nuclei_data = load_json(prog_dir / "nuclei" / "lives-nuclei.json")
        new_prog["nuclei"] = list(nuclei_data.keys())
        stats["nuclei"] += len(new_prog["nuclei"])

        for key in set(new_prog["nuclei"]) - set(old_prog.get("nuclei", [])):
            info = nuclei_data.get(key, {})
            notify_nuclei(prog, info.get("name",""), info.get("severity",""), info.get("host",""),
                         info.get("matched_at",""), info.get("template",""), info.get("description",""),
                         info.get("first_seen", now()))
            total_notifications += 1
            stats["new"] += 1
            print(f"  🔍 Nuclei [{info.get('severity','?').upper()}]: {info.get('name','')}")

        new_state[prog] = new_prog

    save_state(new_state)

    print(f"\n{'='*50}")
    print(f"✅ Check complete | Notifications: {total_notifications}")
    if stats['new']:
        print(f"   🆕 New items: {stats['new']}")

    if total_notifications > 0:
        notify_pipeline_complete("all", stats)
    else:
        if notify_cfg().get("pipeline_complete", True):
            send(f"✅ **WatchTower Check**\n\nNo changes detected.\n🕐 {now()}")


# ==================== MAIN ====================

if __name__ == "__main__":
    if "--reset" in sys.argv:
        if STATE_FILE.exists():
            STATE_FILE.unlink()
            print("✅ State reset.")
        else:
            print("ℹ️ No state file.")

    elif "--demo" in sys.argv:
        print("🏰 WatchTower - Discord Demo\n")
        if not enabled():
            print("❌ Discord disabled.")
            sys.exit(1)
        notify_new_subdomain("icollab", "example.com", "api.example.com", "subfinder", now())
        notify_new_live_host("icollab", "example.com", "api.example.com", ["1.2.3.4"], now())
        notify_new_http("icollab", "api.example.com", "https://api.example.com", "200", "API", ["PHP","Nginx"], now())
        notify_status_change("icollab", "api.example.com", "https://api.example.com", "200", "500", "API", now())
        notify_nuclei("icollab", "Open Redirect", "medium", "api.example.com", "https://api.example.com/redir", "open-redirect", "Open redirect found", now())
        print("\n✅ Demo sent!")

    elif "--test" in sys.argv:
        print("🏰 WatchTower - Discord Test\n")
        print("✅ Connected!" if send("✅ **WatchTower Test**\n\nConnection successful! 🎉") else "❌ Failed")

    else:
        check_all()