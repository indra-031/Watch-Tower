#!/usr/bin/env python3
"""
WatchTower - DNS All Modules
Runs DNS resolution (shuffledns + dnsx) on all subdomains of all programs.
Reads from: database/<program>/enum-output/all-subdomains.json
Saves to:   database/<program>/dns/dns.json
            database/<program>/dns/lives.json
"""

import sys
import subprocess
import tempfile
import json
from datetime import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading


# =========================
# Colors
# =========================

class colors:
    GRAY = "\033[90m"
    RESET = "\033[0m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    CYAN = "\033[96m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    WHITE = "\033[97m"


# =========================
# Paths
# =========================

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"
NS_DIR = BASE_DIR / "ns"


# =========================
# Configuration
# =========================

PARALLEL = True
MAX_WORKERS = 3
DNS_TIMEOUT = 600


# =========================
# Helpers
# =========================

def current_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def sanitize_name(name: str) -> str:
    return (
        name.strip()
        .lower()
        .replace(" ", "-")
        .replace("/", "-")
        .replace("\\", "-")
        .replace(":", "-")
    )


def run_command_in_bash(command, timeout=600):
    """
    Run a shell command. Returns list of output lines or False.
    """
    try:
        result = subprocess.run(
            ["bash", "-c", command],
            capture_output=True,
            text=True,
            timeout=timeout
        )

        if result.returncode != 0:
            stderr = result.stderr.strip()
            if stderr:
                for line in stderr.splitlines()[-3:]:
                    print(f"     {colors.YELLOW}{line}{colors.RESET}")
            if result.stdout.strip():
                return result.stdout.splitlines()
            return False

        return result.stdout.splitlines()

    except subprocess.TimeoutExpired:
        print(f"     {colors.YELLOW}⏰ Timeout{colors.RESET}")
        return False
    except Exception as e:
        print(f"     {colors.RED}❌ {e}{colors.RESET}")
        return False


def get_all_programs() -> list:
    """
    Get all programs with their valid scopes.
    Returns list of dicts.
    """
    if not DATABASE_DIR.exists():
        return []

    programs = []

    for program_dir in sorted(DATABASE_DIR.iterdir()):
        if not program_dir.is_dir():
            continue

        program_file = program_dir / "program.json"
        if not program_file.exists():
            continue

        try:
            with program_file.open("r", encoding="utf-8") as f:
                prog_data = json.load(f)
        except (json.JSONDecodeError, Exception):
            continue

        program_name = prog_data.get("program_name", program_dir.name)
        scopes = prog_data.get("scope", [])

        # Filter out empty/null scopes
        scopes = [s.strip() for s in scopes if s and s.strip()]

        # Load all-subdomains.json
        all_subs_file = program_dir / "enum-output" / "all-subdomains.json"
        if not all_subs_file.exists():
            print(f"{colors.YELLOW}⚠️ No all-subdomains.json for {program_name}, skipping{colors.RESET}")
            continue

        try:
            with all_subs_file.open("r", encoding="utf-8") as f:
                all_subs = json.load(f)
        except (json.JSONDecodeError, Exception):
            continue

        # Collect subdomain names
        if isinstance(all_subs, dict):
            subdomains = sorted(all_subs.keys())
        elif isinstance(all_subs, list):
            subdomains = sorted(all_subs)
        else:
            subdomains = []

        if not subdomains:
            print(f"{colors.YELLOW}⚠️ No subdomains for {program_name}, skipping{colors.RESET}")
            continue

        programs.append({
            "program_name": program_name,
            "scopes": scopes,
            "subdomains": subdomains,
            "path": program_dir
        })

    return programs


def get_resolvers_file() -> str:
    """
    Find resolvers file.
    """
    local = NS_DIR / "resolvers.txt"
    if local.exists():
        return str(local)

    home = Path.home() / ".resolvers.txt"
    if home.exists():
        return str(home)

    return "8.8.8.8,1.1.1.1"


def run_dns(domain: str, subdomains: list) -> list:
    """
    Run shuffledns + dnsx on subdomains for a domain.
    Returns list of parsed JSON results.
    """
    if not subdomains:
        return []

    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
        for sub in subdomains:
            f.write(f"{sub}\n")
        subdomains_file = f.name

    resolvers = get_resolvers_file()

    command = (
        f"shuffledns -l {subdomains_file} "
        f"-r {resolvers} "
        f"-mode resolve "
        f"-sw {domain} "
        f"| dnsx -silent -t 10 -rl 30 -resp -json"
    )

    print(f"     {colors.GRAY}Running dnsx on {domain}...{colors.RESET}")

    results = run_command_in_bash(command, DNS_TIMEOUT)

    try:
        Path(subdomains_file).unlink()
    except:
        pass

    if not results:
        return []

    parsed = []
    for line in results:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            parsed.append(obj)
        except json.JSONDecodeError:
            continue

    return parsed


def save_dns_output(program_path: Path, domain: str, results: list):
    """
    Save DNS scan to database/<program>/dns/dns.json
    """
    dns_dir = program_path / "dns"
    dns_dir.mkdir(parents=True, exist_ok=True)

    output_file = dns_dir / "dns.json"

    existing = {"scans": []}
    if output_file.exists():
        try:
            with output_file.open("r", encoding="utf-8") as f:
                existing = json.load(f)
        except (json.JSONDecodeError, Exception):
            pass

    scan_entry = {
        "timestamp": current_time(),
        "domain": domain,
        "source": "shuffledns+dnsx",
        "lives_count": len(results),
        "hosts": []
    }

    for obj in results:
        scan_entry["hosts"].append({
            "host": obj.get("host", ""),
            "ips": obj.get("a", []),
            "cname": obj.get("cname", ""),
            "status_code": obj.get("status_code", "")
        })

    existing["scans"].append(scan_entry)

    with output_file.open("w", encoding="utf-8") as f:
        json.dump(existing, f, indent=4, ensure_ascii=False)

    print(f"     {colors.GREEN}💾 dns.json saved{colors.RESET}")


def save_lives(program_path: Path, domain: str, results: list):
    """
    Update master lives.json with new results.
    """
    dns_dir = program_path / "dns"
    dns_dir.mkdir(parents=True, exist_ok=True)

    lives_file = dns_dir / "lives.json"

    existing = {}
    if lives_file.exists():
        try:
            with lives_file.open("r", encoding="utf-8") as f:
                existing = json.load(f)
        except (json.JSONDecodeError, Exception):
            pass

    new_count = 0
    for obj in results:
        host = obj.get("host", "")
        if not host:
            continue

        if host not in existing:
            new_count += 1

        existing[host] = {
            "domain": domain,
            "ips": obj.get("a", []),
            "cname": obj.get("cname", ""),
            "last_seen": current_time()
        }

    with lives_file.open("w", encoding="utf-8") as f:
        json.dump(existing, f, indent=4, ensure_ascii=False)

    if new_count:
        print(f"     {colors.GREEN}🆕 {new_count} new live hosts{colors.RESET}")
    print(f"     {colors.CYAN}📋 Total live: {len(existing)}{colors.RESET}")


def process_domain(program: dict, domain: str) -> int:
    """
    Run DNS on all subdomains for one domain.
    Returns number of live hosts found.
    """
    program_name = program["program_name"]
    program_path = program["path"]
    subdomains = program["subdomains"]

    print(f"     {colors.WHITE}🔧 DNS on {domain} ({len(subdomains)} subs)...{colors.RESET}")

    results = run_dns(domain, subdomains)

    if not results:
        print(f"     {colors.YELLOW}⚠️ No live hosts for {domain}{colors.RESET}")
        save_dns_output(program_path, domain, [])
        return 0

    print(f"     {colors.GREEN}✅ {len(results)} live hosts{colors.RESET}")

    save_dns_output(program_path, domain, results)
    save_lives(program_path, domain, results)

    return len(results)


# =========================
# Main
# =========================

if __name__ == "__main__":
    print(f"{colors.CYAN}[{current_time()}] WatchTower — DNS All{colors.RESET}")
    print()

    programs = get_all_programs()

    if not programs:
        print(f"{colors.RED}❌ No programs with subdomains found.{colors.RESET}")
        print(f"{colors.YELLOW}   Run watch_enum_all.py first.{colors.RESET}")
        sys.exit(1)

    print(f"{colors.CYAN}📦 Programs : {len(programs)}{colors.RESET}")
    print(f"{colors.CYAN}⚡ Mode     : {'Parallel' if PARALLEL else 'Sequential'}{colors.RESET}")
    if PARALLEL:
        print(f"{colors.CYAN}   Workers : {MAX_WORKERS}{colors.RESET}")
    print()

    total_live = 0
    total_domains = 0
    lock = threading.Lock()

    for program in programs:
        program_name = program["program_name"]
        scopes = program["scopes"]
        subdomains = program["subdomains"]

        print(f"{colors.BLUE}{'='*60}{colors.RESET}")
        print(f"{colors.BLUE}🎯 {program_name}{colors.RESET}")
        print(f"{colors.BLUE}   Scopes: {', '.join(scopes)}{colors.RESET}")
        print(f"{colors.BLUE}   Subs  : {len(subdomains)}{colors.RESET}")
        print(f"{colors.BLUE}{'='*60}{colors.RESET}")

        if PARALLEL and len(scopes) > 1:
            with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(scopes))) as executor:
                futures = {
                    executor.submit(process_domain, program, scope): scope
                    for scope in scopes
                }
                for future in as_completed(futures):
                    scope = futures[future]
                    try:
                        live_count = future.result()
                        with lock:
                            total_domains += 1
                            total_live += live_count
                    except Exception as e:
                        print(f"{colors.RED}❌ Thread error on {scope}: {e}{colors.RESET}")
                        with lock:
                            total_domains += 1
        else:
            for i, scope in enumerate(scopes, 1):
                print(f"\n{colors.CYAN}[{i}/{len(scopes)}] Domain: {scope}{colors.RESET}")
                live_count = process_domain(program, scope)
                total_domains += 1
                total_live += live_count

        print()

    # Final summary
    print(f"{colors.GREEN}{'='*60}{colors.RESET}")
    print(f"{colors.GREEN}✅ DNS All completed{colors.RESET}")
    print(f"{colors.GREEN}   Programs : {len(programs)}{colors.RESET}")
    print(f"{colors.GREEN}   Domains  : {total_domains}{colors.RESET}")
    print(f"{colors.GREEN}   Live     : {total_live}{colors.RESET}")
    print(f"{colors.GREEN}{'='*60}{colors.RESET}")