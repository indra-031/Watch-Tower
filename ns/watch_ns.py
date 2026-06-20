#!/usr/bin/env python3
"""
WatchTower - DNS Module
Runs dnsx (with shuffledns) on subdomains from subfinder output
and saves live hosts with their IPs to:
database/<program-name>/dns/dns.json
database/<program-name>/dns/lives.json
"""

import sys
import os
import subprocess
import re
import tempfile
import json
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse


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


# =========================
# Paths
# =========================

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"


# =========================
# Helpers
# =========================

def current_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def extract_domain(raw_input: str) -> str:
    """
    Extract pure domain from any input format.
    """
    raw_input = raw_input.strip().lstrip("*.")
    
    if "://" not in raw_input:
        return raw_input.lower().rstrip("/")
    
    parsed = urlparse(raw_input)
    domain = parsed.hostname
    
    if not domain:
        match = re.search(r'(?:https?://)?([^/:\s]+)', raw_input)
        if match:
            domain = match.group(1)
    
    return domain.lower() if domain else raw_input.lower()


def sanitize_name(name: str) -> str:
    """
    Convert program name into safe directory name.
    """
    return (
        name.strip()
        .lower()
        .replace(" ", "-")
        .replace("/", "-")
        .replace("\\", "-")
        .replace(":", "-")
    )


def run_command_in_bash(command):
    try:
        result = subprocess.run(
            ["bash", "-c", command],
            capture_output=True,
            text=True,
            timeout=600
        )

        if result.returncode != 0:
            print(f"{colors.YELLOW}Error occurred:{colors.RESET} {result.stderr[:500]}")
            return False

        return result.stdout.splitlines()
    
    except subprocess.TimeoutExpired:
        print(f"{colors.YELLOW}⏰ Command timed out{colors.RESET}")
        return False
    except subprocess.CalledProcessError as exc:
        print(f"{colors.RED}Status: FAIL{colors.RESET} {exc.returncode} {exc.output[:200] if exc.output else ''}")
        return False


def get_subdomains(program_name: str, domain: str) -> list:
    """
    Load subdomains for a specific domain from subfinder.json.
    Looks in: database/<program-name>/enum-output/subfinder.json
    
    Returns only subdomains belonging to the given domain.
    """
    safe_name = sanitize_name(program_name)
    subfinder_file = DATABASE_DIR / safe_name / "enum-output" / "subfinder.json"
    
    if not subfinder_file.exists():
        print(f"{colors.YELLOW}⚠️ No subfinder.json found for program '{program_name}'{colors.RESET}")
        print(f"{colors.YELLOW}   Expected: {subfinder_file}{colors.RESET}")
        print(f"{colors.YELLOW}   Run watch_subfinder.py first{colors.RESET}")
        return []
    
    try:
        with subfinder_file.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, Exception) as e:
        print(f"{colors.RED}❌ Error reading subfinder.json: {e}{colors.RESET}")
        return []

    # Collect all subdomains from all scans that match this domain
    all_subdomains = set()
    scans = data.get("scans", [])
    
    for scan in scans:
        if scan.get("domain") == domain:
            subs = scan.get("subdomains", [])
            all_subdomains.update(subs)

    if not all_subdomains:
        print(f"{colors.YELLOW}⚠️ No subdomains found for domain '{domain}' in program '{program_name}'{colors.RESET}")
        return []

    subdomains_list = sorted(list(all_subdomains))
    print(f"{colors.CYAN}📋 Loaded {len(subdomains_list)} unique subdomains for {domain}{colors.RESET}")
    
    return subdomains_list


def find_program_by_scope(scope_name: str) -> dict | None:
    """
    Search all program.json files in database/ for matching scope.
    """
    if not DATABASE_DIR.exists():
        return None

    for program_dir in DATABASE_DIR.iterdir():
        if not program_dir.is_dir():
            continue

        program_file = program_dir / "program.json"
        if not program_file.exists():
            continue

        try:
            with program_file.open("r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, Exception):
            continue

        scopes = data.get("scope", []) + data.get("ooscope", [])

        for scope in scopes:
            clean_scope = scope.lstrip("*.").lower()
            if scope_name == clean_scope or scope_name.endswith("." + clean_scope):
                return data

    return None


def run_dnsx(subdomains_list: list, domain: str) -> list:
    """
    Run shuffledns + dnsx on subdomains list.
    Returns list of parsed JSON results.
    """
    if not subdomains_list:
        print(f"{colors.YELLOW}⚠️ No subdomains to resolve{colors.RESET}")
        return []

    # Create temp file with subdomains
    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as temp_file:
        for sub in subdomains_list:
            temp_file.write(f"{sub}\n")
        subdomains_file = temp_file.name

    resolvers_file = BASE_DIR / "resolvers.txt"
    
    if resolvers_file.exists():
        resolver_path = str(resolvers_file)
    else:
        resolver_path = os.path.expanduser("~/.resolvers.txt")
        if not os.path.exists(resolver_path):
            print(f"{colors.YELLOW}⚠️ No resolvers.txt found, using default resolvers{colors.RESET}")
            resolver_path = "8.8.8.8,1.1.1.1"

    command = (
        f"shuffledns -l {subdomains_file} "
        f"-r {resolver_path} "
        f"-mode resolve "
        f"-sw {domain} "
        f"| dnsx -silent -t 10 -rl 30 -resp -json"
    )

    print(f"{colors.GRAY}Executing command: {command}{colors.RESET}")
    
    results = run_command_in_bash(command)
    
    # Clean up temp file
    try:
        os.unlink(subdomains_file)
    except:
        pass

    if not results:
        return []

    # Parse JSON results
    parsed_results = []
    for line in results:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            parsed_results.append(obj)
        except json.JSONDecodeError:
            continue

    print(f"{colors.GREEN}✅ Resolved {len(parsed_results)} live hosts{colors.RESET}")
    
    return parsed_results


def save_dns_output(program_name: str, domain: str, results: list):
    """
    Save DNS scan results to:
    database/<program-name>/dns/dns.json
    """
    safe_name = sanitize_name(program_name)
    dns_dir = DATABASE_DIR / safe_name / "dns"
    output_file = dns_dir / "dns.json"

    dns_dir.mkdir(parents=True, exist_ok=True)

    # Load existing scans
    existing_data = {"scans": []}
    if output_file.exists():
        try:
            with output_file.open("r", encoding="utf-8") as f:
                existing_data = json.load(f)
        except (json.JSONDecodeError, Exception):
            existing_data = {"scans": []}

    # Build scan entry
    scan_entry = {
        "timestamp": current_time(),
        "domain": domain,
        "source": "dnsx+shuffledns",
        "lives_count": len(results),
        "hosts": []
    }

    for obj in results:
        host_entry = {
            "host": obj.get("host", ""),
            "ips": obj.get("a", []),
            "cname": obj.get("cname", ""),
            "status_code": obj.get("status_code", "")
        }
        scan_entry["hosts"].append(host_entry)

    existing_data["scans"].append(scan_entry)

    # Save
    with output_file.open("w", encoding="utf-8") as f:
        json.dump(existing_data, f, indent=4, ensure_ascii=False)

    print(f"{colors.GREEN}💾 DNS scan saved to {output_file}{colors.RESET}")


def save_lives(program_name: str, domain: str, results: list):
    """
    Save/update master list of all live hosts with IPs.
    Stored in: database/<program-name>/dns/lives.json
    """
    safe_name = sanitize_name(program_name)
    dns_dir = DATABASE_DIR / safe_name / "dns"
    lives_file = dns_dir / "lives.json"

    dns_dir.mkdir(parents=True, exist_ok=True)

    # Load existing lives
    existing_lives = {}
    if lives_file.exists():
        try:
            with lives_file.open("r", encoding="utf-8") as f:
                existing_lives = json.load(f)
        except (json.JSONDecodeError, Exception):
            existing_lives = {}

    # Update with new results
    new_count = 0
    for obj in results:
        host = obj.get("host", "")
        ips = obj.get("a", [])

        if not host:
            continue

        if host not in existing_lives:
            new_count += 1

        existing_lives[host] = {
            "domain": domain,
            "ips": ips,
            "cname": obj.get("cname", ""),
            "last_seen": current_time()
        }

    # Save
    with lives_file.open("w", encoding="utf-8") as f:
        json.dump(existing_lives, f, indent=4, ensure_ascii=False)

    print(f"{colors.GREEN}🆕 {new_count} new live hosts added{colors.RESET}")
    print(f"{colors.CYAN}📋 Total live hosts for {program_name}: {len(existing_lives)}{colors.RESET}")


# =========================
# Main
# =========================

if __name__ == "__main__":
    raw_input = sys.argv[1] if len(sys.argv) > 1 else False

    if raw_input is False:
        print(f"Usage: python3 watch_dns.py <scope_name | URL>")
        print(f"Examples:")
        print(f"  python3 watch_dns.py example.com")
        print(f"  python3 watch_dns.py https://example.com/")
        sys.exit(1)

    # Extract clean domain
    domain = extract_domain(raw_input)
    
    if raw_input != domain:
        print(f"{colors.GRAY}Input: {raw_input}{colors.RESET}")
        print(f"{colors.GRAY}Extracted domain: {domain}{colors.RESET}")

    # Check if domain exists in watchtower
    program = find_program_by_scope(domain)

    if not program:
        print(f"{colors.RED}[{current_time()}] domain '{domain}' does not exist in watchtower{colors.RESET}")
        print(f"{colors.YELLOW}Make sure a program.json with this scope exists{colors.RESET}")
        sys.exit(1)

    program_name = program.get("program_name", "unknown")
    print(f"{colors.CYAN}[{current_time()}] running DNS module for '{domain}'{colors.RESET}")
    print(f"{colors.CYAN}📦 Program: {program_name}{colors.RESET}")

    # Load subdomains from subfinder output (from program's folder)
    subdomains = get_subdomains(program_name, domain)

    if not subdomains:
        print(f"{colors.YELLOW}[{current_time()}] No subdomains to resolve. Run watch_subfinder.py first.{colors.RESET}")
        sys.exit(0)

    # Run DNS resolution
    dns_results = run_dnsx(subdomains, domain)

    if not dns_results:
        print(f"{colors.YELLOW}[{current_time()}] No live hosts found for {domain}{colors.RESET}")
        sys.exit(0)

    # Save results under program's folder
    save_dns_output(program_name, domain, dns_results)
    save_lives(program_name, domain, dns_results)

    # Print summary
    safe_name = sanitize_name(program_name)
    print(f"\n{colors.GREEN}{'='*50}{colors.RESET}")
    print(f"{colors.GREEN}✅ DNS scan completed for {domain}{colors.RESET}")
    print(f"{colors.GREEN}   Program: {program_name}{colors.RESET}")
    print(f"{colors.GREEN}   Live hosts: {len(dns_results)}{colors.RESET}")
    print(f"{colors.GREEN}   Output: {DATABASE_DIR / safe_name / 'dns' / 'dns.json'}{colors.RESET}")
    print(f"{colors.GREEN}   Lives:  {DATABASE_DIR / safe_name / 'dns' / 'lives.json'}{colors.RESET}")
    print(f"{colors.GREEN}{'='*50}{colors.RESET}")