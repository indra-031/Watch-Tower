#!/usr/bin/env python3
"""
WatchTower - Nuclei Fresh Module
Runs nuclei ONLY on fresh/changed HTTP services.
Tracks tested hosts in database/<program>/nuclei/fresh-tested-nuclei.json

Usage:
  python3 watch_nuclei_fresh.py              # Only fresh & changed
  python3 watch_nuclei_fresh.py --force      # Re-scan all fresh
"""

import sys, os, subprocess, tempfile, json
from datetime import datetime, timedelta
from pathlib import Path

class colors:
    GRAY="\033[90m"; RESET="\033[0m"; GREEN="\033[92m"; YELLOW="\033[93m"
    RED="\033[91m"; CYAN="\033[96m"; BLUE="\033[94m"; MAGENTA="\033[95m"

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"
NUCLEI_DIR = BASE_DIR / "nuclei"

def current_time(): return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def is_fresh(ts): 
    if not ts or ts=="unknown": return False
    try: return (datetime.now() - datetime.strptime(ts,"%Y-%m-%d %H:%M:%S")) <= timedelta(hours=24)
    except: return False

def run_realtime(cmd):
    print(f"{colors.GRAY}Executing: {cmd[:120]}...{colors.RESET}")
    all_out=[]
    try:
        p = subprocess.Popen(["bash","-c",cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        for line in p.stdout:
            line=line.strip()
            if line:
                all_out.append(line)
                try:
                    obj=json.loads(line)
                    sev=obj.get("info",{}).get("severity","info").upper()
                    name=obj.get("info",{}).get("name","?")
                    host=obj.get("host","")
                    c=colors.RED if sev in ["CRITICAL","HIGH"] else colors.YELLOW if sev=="MEDIUM" else colors.GREEN if sev=="LOW" else colors.GRAY
                    print(f"{c}[{sev}]{colors.RESET} {name} → {host}")
                except: pass
        p.wait()
        err=p.stderr.read().strip()
        if err:
            for l in err.splitlines()[:3]:
                if "error" in l.lower() or "fail" in l.lower(): print(f"{colors.RED}{l}{colors.RESET}")
        return "\n".join(all_out)
    except Exception as e:
        print(f"{colors.RED}Error: {e}{colors.RESET}")
        return ""

def get_all_programs():
    if not DATABASE_DIR.exists(): return []
    progs=[]
    for d in DATABASE_DIR.iterdir():
        if not d.is_dir(): continue
        f=d/"program.json"
        if not f.exists(): continue
        try: progs.append({"name":json.loads(f.read_text()).get("program_name",d.name),"path":d})
        except: pass
    return progs

def get_urls_to_scan(prog_dir: Path, force=False) -> tuple:
    """
    Returns (urls_to_scan, all_lives_dict, skipped_count)
    Uses database/<program>/nuclei/fresh-tested-nuclei.json
    Only compares status_code and url, not last_seen.
    """
    lf = prog_dir / "http" / "lives-http.json"
    if not lf.exists(): return [], {}, 0
    
    try: lives = json.loads(lf.read_text())
    except: return [], {}, 0
    
    nuclei_dir = prog_dir / "nuclei"
    nuclei_dir.mkdir(parents=True, exist_ok=True)
    tested_file = nuclei_dir / "fresh-tested-nuclei.json"
    tested = json.loads(tested_file.read_text()) if tested_file.exists() else {}
    
    urls_to_scan = []
    skipped = 0
    
    for host, info in lives.items():
        url = info.get("url", "")
        if not url: continue
        
        status = str(info.get("status_code", ""))
        last_seen = info.get("last_seen", "")
        
        if not is_fresh(last_seen):
            continue
        
        if force:
            urls_to_scan.append(url)
            continue
        
        prev = tested.get(host, {})
        # Only compare status_code and url - not last_seen
        if (host not in tested or 
            prev.get("status_code","") != status or
            prev.get("url","") != url):
            urls_to_scan.append(url)
        else:
            skipped += 1
    
    return urls_to_scan, lives, skipped

def mark_as_tested(prog_dir: Path, hosts_scanned: list, lives: dict):
    """Update fresh-tested-nuclei.json with scanned hosts."""
    nuclei_dir = prog_dir / "nuclei"
    nuclei_dir.mkdir(parents=True, exist_ok=True)
    tested_file = nuclei_dir / "fresh-tested-nuclei.json"
    tested = json.loads(tested_file.read_text()) if tested_file.exists() else {}
    
    ts = current_time()
    for host in hosts_scanned:
        info = lives.get(host, {})
        tested[host] = {
            "status_code": str(info.get("status_code", "")),
            "url": info.get("url", ""),
            "last_seen": info.get("last_seen", ""),
            "scanned_at": ts
        }
    
    tested_file.write_text(json.dumps(tested, indent=4, ensure_ascii=False))

def get_config():
    for p in [NUCLEI_DIR/"nuclei-public.yaml", Path.home()/"nuclei-config.yaml"]:
        if p.exists(): return str(p)
    return None

def save(prog_dir: Path, prog_name: str, findings: list):
    nd = prog_dir / "nuclei"; nd.mkdir(parents=True, exist_ok=True)
    ts = current_time()

    nf = nd / "nuclei.json"
    ex = json.loads(nf.read_text()) if nf.exists() else {"scans":[]}
    entry = {"timestamp":ts, "program_name":prog_name, "source":"nuclei_fresh", "findings_count":len(findings), "findings":[]}
    for obj in findings:
        entry["findings"].append({
            "template":obj.get("template-id",obj.get("template","")),
            "name":obj.get("info",{}).get("name",""),
            "severity":obj.get("info",{}).get("severity",""),
            "host":obj.get("host",""), "matched_at":obj.get("matched-at",""),
            "description":obj.get("info",{}).get("description",""),
            "tags":obj.get("info",{}).get("tags",[]), "type":obj.get("type","")
        })
    ex["scans"].append(entry)
    nf.write_text(json.dumps(ex, indent=4, ensure_ascii=False))

    lf = nd / "lives-nuclei.json"
    lv = json.loads(lf.read_text()) if lf.exists() else {}
    new=0
    for obj in findings:
        tid=obj.get("template-id",obj.get("template",""))
        host=obj.get("host",""); matched=obj.get("matched-at","")
        if not tid: continue
        key=f"{tid}||{host}||{matched}"
        if key not in lv: new+=1
        lv[key]={"template":tid,"name":obj.get("info",{}).get("name",""),"severity":obj.get("info",{}).get("severity",""),
                  "host":host,"matched_at":matched,"description":obj.get("info",{}).get("description",""),
                  "tags":obj.get("info",{}).get("tags",[]),"type":obj.get("type",""),
                  "first_seen":lv.get(key,{}).get("first_seen",ts),"last_seen":ts}
    lf.write_text(json.dumps(lv, indent=4, ensure_ascii=False))
    
    print(f"\n{colors.GREEN}💾 Saved → {nd}{colors.RESET}")
    if new: print(f"{colors.GREEN}🆕 {new} new findings{colors.RESET}")
    print(f"{colors.CYAN}📋 Total: {len(lv)}{colors.RESET}")

if __name__ == "__main__":
    force = "--force" in sys.argv
    print(f"{colors.CYAN}[{current_time()}] WatchTower — Nuclei Fresh (24h){' [Force]' if force else ''}{colors.RESET}\n")
    
    progs = get_all_programs()
    if not progs:
        print(f"{colors.RED}❌ No programs found.{colors.RESET}")
        sys.exit(1)

    print(f"{colors.CYAN}📦 Programs: {len(progs)}{colors.RESET}")
    cfg = get_config()
    if cfg: print(f"{colors.GRAY}Config: {cfg}{colors.RESET}")
    print()

    total = 0
    for prog in progs:
        pn, pd = prog["name"], prog["path"]
        print(f"{colors.BLUE}{'─'*50}{colors.RESET}")
        print(f"{colors.BLUE}🎯 {pn}{colors.RESET}")
        
        urls, lives, skipped = get_urls_to_scan(pd, force)
        if not urls:
            msg = f"⚠️ No URLs to scan for {pn}"
            if skipped: msg += f" ({skipped} already tested)"
            print(f"{colors.YELLOW}{msg}{colors.RESET}")
            continue

        print(f"{colors.CYAN}🎯 URLs to scan: {len(urls)}{colors.RESET}")
        if skipped: print(f"     {colors.GRAY}({skipped} skipped - already tested){colors.RESET}")
        
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as tf:
            for u in urls: tf.write(f"{u}\n")
            uf = tf.name

        cmd = f"nuclei -l {uf} -jsonl -stats -silent"
        if cfg: cmd += f" -config {cfg}"

        output = run_realtime(cmd)
        try: os.unlink(uf)
        except: pass

        # Mark as tested
        scanned_hosts = []
        for u in urls:
            for host, info in lives.items():
                if info.get("url") == u:
                    scanned_hosts.append(host)
                    break
        mark_as_tested(pd, scanned_hosts, lives)

        if not output:
            print(f"{colors.GREEN}✅ No vulnerabilities found!{colors.RESET}")
            save(pd, pn, [])
            continue

        findings = []
        for line in output.splitlines():
            line=line.strip()
            if not line: continue
            try: findings.append(json.loads(line))
            except: pass

        if not findings:
            print(f"{colors.GREEN}✅ No vulnerabilities found!{colors.RESET}")
            save(pd, pn, [])
            continue

        sevs={}
        for f in findings:
            s = f.get("info",{}).get("severity","unknown").lower()
            sevs[s]=sevs.get(s,0)+1
        print(f"\n{colors.GREEN}✅ Found {len(findings)} issues:{colors.RESET}")
        for s in ["critical","high","medium","low","info"]:
            if sevs.get(s):
                c = colors.RED if s=="critical" else colors.YELLOW if s=="high" else colors.BLUE if s=="medium" else colors.GRAY
                print(f"   {c}{s}: {sevs[s]}{colors.RESET}")

        save(pd, pn, findings)
        total += len(findings)
        print()

    print(f"{colors.GREEN}{'='*50}{colors.RESET}")
    print(f"{colors.GREEN}✅ Nuclei Fresh completed | Total findings: {total}{colors.RESET}")