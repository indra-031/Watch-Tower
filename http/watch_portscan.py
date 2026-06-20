#!/usr/bin/env python3
"""
WatchTower - Port Scan Module
Scans HTTP services for open ports using naabu.
Tracks tested hosts in database/<program>/portscan/fresh-tested-naabu.json

Usage:
  python3 watch_portscan.py --all                     # All programs, all hosts
  python3 watch_portscan.py --all --fresh             # Only fresh hosts, skip tested
  python3 watch_portscan.py --all --fresh --force     # Fresh hosts, ignore tested
  python3 watch_portscan.py <domain>                  # Single domain, all hosts
"""

import sys, os, subprocess, tempfile, json
from datetime import datetime, timedelta
from pathlib import Path

class colors:
    GRAY="\033[90m"; RESET="\033[0m"; GREEN="\033[92m"; YELLOW="\033[93m"
    RED="\033[91m"; CYAN="\033[96m"; BLUE="\033[94m"; MAGENTA="\033[95m"

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"
DEFAULT_PORTS = "80,443,8080,8443,3000,5000,8000,9000,9090,9443,3306,5432,6379,27017,22,21,25,53,110,143,993,995"

def now(): return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
def sanitize(n): return n.strip().lower().replace(" ","-").replace("/","-").replace("\\","-").replace(":","-")

def is_fresh(ts):
    if not ts or ts=="unknown": return False
    try: return (datetime.now() - datetime.strptime(ts,"%Y-%m-%d %H:%M:%S")) <= timedelta(hours=24)
    except: return False

def run(cmd, timeout=300):
    print(f"     {colors.GRAY}$ {cmd[:120]}...{colors.RESET}")
    try:
        r = subprocess.run(["bash","-c",cmd], capture_output=True, text=True, timeout=timeout)
        if r.returncode != 0 and r.stderr.strip():
            for l in r.stderr.strip().splitlines()[-2:]: print(f"     {colors.YELLOW}{l[:150]}{colors.RESET}")
        return r.stdout.strip().splitlines() if r.stdout.strip() else []
    except subprocess.TimeoutExpired:
        print(f"     {colors.YELLOW}⏰ Timeout{colors.RESET}"); return []
    except Exception as e:
        print(f"     {colors.RED}❌ {e}{colors.RESET}"); return []

def get_hosts_to_scan(prog_dir: Path, fresh_only=False, force=False) -> tuple:
    lf = prog_dir / "http" / "lives-http.json"
    if not lf.exists(): return [], {}, 0
    
    try: lives = json.loads(lf.read_text())
    except: return [], {}, 0
    
    ps_dir = prog_dir / "portscan"
    ps_dir.mkdir(parents=True, exist_ok=True)
    tested_file = ps_dir / "fresh-tested-naabu.json"
    tested = json.loads(tested_file.read_text()) if tested_file.exists() else {}
    
    hosts_to_scan = []
    skipped = 0
    
    for host, info in lives.items():
        url = info.get("url", "")
        if not url: continue
        
        status = str(info.get("status_code", ""))
        last_seen = info.get("last_seen", "")
        
        if not fresh_only:
            hosts_to_scan.append(host)
            continue
        
        if not is_fresh(last_seen):
            continue
        
        if force:
            hosts_to_scan.append(host)
            continue
        
        prev = tested.get(host, {})
        # فقط status_code و url مقایسه بشه - نه last_seen
        if (host not in tested or 
            prev.get("status_code","") != status or
            prev.get("url","") != url):
            hosts_to_scan.append(host)
        else:
            skipped += 1
    
    return hosts_to_scan, lives, skipped

def mark_as_tested(prog_dir: Path, hosts_scanned: list, lives: dict):
    ps_dir = prog_dir / "portscan"
    ps_dir.mkdir(parents=True, exist_ok=True)
    tested_file = ps_dir / "fresh-tested-naabu.json"
    tested = json.loads(tested_file.read_text()) if tested_file.exists() else {}
    
    ts = now()
    for host in hosts_scanned:
        info = lives.get(host, {})
        tested[host] = {
            "status_code": str(info.get("status_code", "")),
            "url": info.get("url", ""),
            "last_seen": info.get("last_seen", ""),
            "scanned_at": ts
        }
    
    tested_file.write_text(json.dumps(tested, indent=4, ensure_ascii=False))

def get_all_programs():
    if not DATABASE_DIR.exists(): return []
    progs = []
    for d in DATABASE_DIR.iterdir():
        if d.is_dir() and (d/"program.json").exists():
            try:
                data = json.loads((d/"program.json").read_text())
                progs.append({"name": data.get("program_name", d.name), "path": d})
            except: pass
    return progs

def run_portscan(hosts: list) -> dict:
    if not hosts: return {}
    
    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
        for h in hosts: f.write(f"{h}\n")
        hosts_file = f.name
    
    print(f"     {colors.CYAN}🔌 Scanning {len(hosts)} host(s)...{colors.RESET}")
    
    cmd = f"naabu -l {hosts_file} -p {DEFAULT_PORTS} -silent -json 2>/dev/null"
    results = run(cmd, timeout=60 + len(hosts) * 10)
    
    try: os.unlink(hosts_file)
    except: pass
    
    if not results:
        return {}
    
    host_ports = {}
    for line in results:
        line = line.strip()
        if not line: continue
        try:
            obj = json.loads(line)
            host = obj.get("host","")
            port = obj.get("port","")
            if host and port:
                host_ports.setdefault(host, []).append(str(port))
        except:
            if ":" in line:
                parts = line.split(":")
                host_ports.setdefault(parts[0], []).append(str(parts[1]))
    
    for host in host_ports:
        host_ports[host] = sorted(set(host_ports[host]), key=lambda x: int(x))
    
    return host_ports

def save_results(prog_name: str, domain: str, host_ports: dict):
    sn = sanitize(prog_name)
    ps_dir = DATABASE_DIR / sn / "portscan"
    ps_dir.mkdir(parents=True, exist_ok=True)
    ts = now()
    
    # portscan.json
    ps_file = ps_dir / "portscan.json"
    existing = json.loads(ps_file.read_text()) if ps_file.exists() else {"scans":[]}
    existing["scans"].append({
        "timestamp": ts, "domain": domain, "program_name": prog_name,
        "source": "naabu", "hosts_scanned": len(host_ports),
        "total_ports": sum(len(p) for p in host_ports.values()),
        "hosts": [{"host": h, "ports": p} for h,p in sorted(host_ports.items())]
    })
    ps_file.write_text(json.dumps(existing, indent=4, ensure_ascii=False))
    
    # lives-portscan.json
    lf = ps_dir / "lives-portscan.json"
    lives = json.loads(lf.read_text()) if lf.exists() else {}
    new_hosts = new_ports = 0
    
    for host, ports in host_ports.items():
        if host not in lives:
            lives[host] = {"domain": domain, "ports": [], "first_seen": ts, "last_seen": ts}
            new_hosts += 1
        else:
            lives[host]["last_seen"] = ts
        old = set(lives[host]["ports"])
        for p in ports:
            if p not in old: new_ports += 1
        lives[host]["ports"] = sorted(set(lives[host]["ports"] + ports), key=lambda x: int(x))
    
    lf.write_text(json.dumps(lives, indent=4, ensure_ascii=False))
    
    print(f"     {colors.GREEN}💾 Saved → {ps_dir}{colors.RESET}")
    if new_hosts: print(f"     {colors.GREEN}🆕 {new_hosts} new hosts{colors.RESET}")
    if new_ports: print(f"     {colors.GREEN}🔌 {new_ports} new ports{colors.RESET}")
    print(f"     {colors.CYAN}📋 Total: {len(lives)} hosts, {sum(len(v['ports']) for v in lives.values())} ports{colors.RESET}")

def find_program(domain: str):
    for d in DATABASE_DIR.iterdir():
        if d.is_dir() and (d/"program.json").exists():
            try:
                data = json.loads((d/"program.json").read_text())
                if domain in data.get("scope",[]): return data.get("program_name", d.name)
            except: pass
    return None


if __name__ == "__main__":
    fresh_only = "--fresh" in sys.argv
    all_mode = "--all" in sys.argv
    force = "--force" in sys.argv
    
    if all_mode:
        mode = f"{'(Fresh)' if fresh_only else '(All)'}{' [Force]' if force else ''}"
        print(f"{colors.CYAN}[{now()}] WatchTower — Port Scan {mode}{colors.RESET}\n")
        
        progs = get_all_programs()
        if not progs:
            print(f"{colors.RED}❌ No programs found.{colors.RESET}")
            sys.exit(1)
        
        total_hosts = 0
        for prog in progs:
            pn, pd = prog["name"], prog["path"]
            hosts, lives, skipped = get_hosts_to_scan(pd, fresh_only, force)
            
            if not hosts:
                msg = f"⚠️ No hosts to scan for {pn}"
                if fresh_only and skipped: msg += f" ({skipped} already tested)"
                print(f"{colors.YELLOW}{msg}{colors.RESET}")
                continue
            
            print(f"{colors.BLUE}{'─'*50}{colors.RESET}")
            print(f"{colors.BLUE}🔌 {pn} — {len(hosts)} host(s){colors.RESET}")
            if skipped: print(f"     {colors.GRAY}({skipped} skipped - already tested){colors.RESET}")
            
            host_ports = run_portscan(hosts)
            
            # Mark as tested (only in fresh mode)
            if fresh_only:
                mark_as_tested(pd, hosts, lives)
            
            if host_ports:
                domain = "unknown"
                for h in host_ports:
                    if h in lives: domain = lives[h].get("domain","unknown"); break
                save_results(pn, domain, host_ports)
                total_hosts += len(host_ports)
                for host, ports in sorted(host_ports.items()):
                    print(f"     {colors.GREEN}{host}{colors.RESET}: {colors.GRAY}{', '.join(ports)}{colors.RESET}")
            print()
        
        print(f"{colors.GREEN}{'='*50}{colors.RESET}")
        print(f"{colors.GREEN}✅ Port scan complete | Hosts: {total_hosts}{colors.RESET}")
    
    elif len(sys.argv) > 1 and not sys.argv[1].startswith("--"):
        domain = sys.argv[1]
        prog_name = find_program(domain)
        if not prog_name:
            print(f"{colors.RED}Domain '{domain}' not found.{colors.RESET}")
            sys.exit(1)
        pd = DATABASE_DIR / sanitize(prog_name)
        hosts, lives, _ = get_hosts_to_scan(pd, False)
        if not hosts:
            print(f"{colors.YELLOW}No HTTP hosts for {domain}{colors.RESET}")
            sys.exit(0)
        print(f"{colors.CYAN}[{now()}] Port scan for {domain}{colors.RESET}")
        host_ports = run_portscan(hosts)
        if host_ports: save_results(prog_name, domain, host_ports)
    
    else:
        print(f"Usage:")
        print(f"  python3 watch_portscan.py <domain>")
        print(f"  python3 watch_portscan.py --all")
        print(f"  python3 watch_portscan.py --all --fresh")
        print(f"  python3 watch_portscan.py --all --fresh --force")