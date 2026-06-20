#!/usr/bin/env python3
"""
WatchTower - DNS Brute-force All
Runs DNS brute-force on ALL scopes of ALL programs.
"""

import sys, subprocess, json
from datetime import datetime
from pathlib import Path

class colors:
    GRAY="\033[90m"; RESET="\033[0m"; GREEN="\033[92m"; YELLOW="\033[93m"
    RED="\033[91m"; CYAN="\033[96m"; BLUE="\033[94m"; MAGENTA="\033[95m"; WHITE="\033[97m"

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"
NS_DIR = BASE_DIR / "ns"

def current_time(): return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def get_all_programs():
    if not DATABASE_DIR.exists(): return []
    programs = []
    for d in sorted(DATABASE_DIR.iterdir()):
        if not d.is_dir(): continue
        f = d / "program.json"
        if not f.exists(): continue
        try: data = json.loads(f.read_text())
        except: continue
        scopes = [s.strip() for s in data.get("scope",[]) if s and s.strip()]
        if scopes: programs.append({"name": data.get("program_name", d.name), "scopes": scopes})
    return programs

def run_brute(domain: str) -> bool:
    script = NS_DIR / "watch_ns_brute.py"
    print(f"     {colors.WHITE}🔨 Brute-forcing {domain}...{colors.RESET}")
    try:
        r = subprocess.run(["python3", str(script), domain], capture_output=True, text=True, timeout=7200, cwd=str(NS_DIR))
        if r.stdout:
            for line in r.stdout.strip().splitlines(): print(f"     {colors.GRAY}{line}{colors.RESET}")
        if r.returncode != 0:
            if r.stderr:
                for line in r.stderr.strip().splitlines()[-3:]: print(f"     {colors.YELLOW}{line[:150]}{colors.RESET}")
            return False
        return True
    except subprocess.TimeoutExpired:
        print(f"     {colors.YELLOW}⏰ Timeout{colors.RESET}"); return False
    except Exception as e:
        print(f"     {colors.RED}❌ {e}{colors.RESET}"); return False

if __name__ == "__main__":
    print(f"{colors.CYAN}[{current_time()}] WatchTower — DNS Brute-force All{colors.RESET}\n")
    
    programs = get_all_programs()
    if not programs:
        print(f"{colors.RED}❌ No programs found.{colors.RESET}")
        sys.exit(1)

    all_scopes = []
    for p in programs:
        for s in p["scopes"]:
            if s not in all_scopes: all_scopes.append(s)

    print(f"{colors.CYAN}📦 Programs: {len(programs)}{colors.RESET}")
    print(f"{colors.CYAN}🌐 Scopes:   {len(all_scopes)}{colors.RESET}")
    print(f"{colors.YELLOW}⚠️  This is VERY resource-intensive!{colors.RESET}\n")

    ok, fail = 0, 0
    for i, scope in enumerate(all_scopes, 1):
        print(f"{colors.BLUE}{'='*60}{colors.RESET}")
        print(f"{colors.BLUE}[{i}/{len(all_scopes)}] {scope}{colors.RESET}")
        print(f"{colors.BLUE}{'='*60}{colors.RESET}")
        if run_brute(scope): ok += 1
        else: fail += 1
        print()

    print(f"{colors.GREEN}{'='*60}{colors.RESET}")
    print(f"{colors.GREEN}✅ Complete | Success: {ok} | Failed: {fail}{colors.RESET}")