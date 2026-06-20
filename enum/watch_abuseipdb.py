#!/usr/bin/env python3
"""
WatchTower - AbuseIPDB Module
Fetches subdomains from AbuseIPDB WHOIS and saves results to:
database/<program-name>/enum-output/abuseipdb.json

Supports:
  - domain.tld
  - https://domain.tld/
  - http://sub.domain.tld/path
"""

import sys
import os
import re
import json
import requests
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


def find_program_by_scope(scope_name: str) -> dict | None:
    """
    Search all program.json files in database/ for matching scope.
    """
    if not DATABASE_DIR.exists():
        print(f"{colors.RED}❌ database/ directory not found{colors.RESET}")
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

        if scope_name in scopes:
            return data
        
        for scope in scopes:
            clean_scope = scope.lstrip("*.").lower()
            if scope_name == clean_scope:
                return data
            if scope_name.endswith("." + clean_scope):
                return data

    return None


def abuseipdb_enum(domain: str) -> list:
    """
    Fetch subdomains from AbuseIPDB WHOIS page.
    Returns list of subdomains.
    """
    url = f"https://www.abuseipdb.com/whois/{domain}"
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36"
        ),
    }

    # Optional: add your session cookie here if needed
    cookies = {
        # "abuseipdb_session": "YOUR-SESSION-HERE",
    }

    print(f"{colors.GRAY}Requesting: {url}{colors.RESET}")

    try:
        response = requests.get(url, headers=headers, cookies=cookies, timeout=30)

        if response.status_code != 200:
            print(f"{colors.YELLOW}Error: {response.status_code} - {response.reason}{colors.RESET}")
            return []

        # Extract subdomains using regex
        # AbuseIPDB shows subdomains in <li> tags
        results = re.findall(r'<li>([\w\.\-]+)</li>', response.text)

        # Build full subdomain names
        subdomains = []
        for result in results:
            result = result.strip().lower()
            if not result:
                continue
            # If it's just a subdomain prefix, append the domain
            if not result.endswith(domain):
                subdomains.append(f"{result}.{domain}")
            else:
                subdomains.append(result)

        # Remove duplicates and sort
        subdomains = sorted(list(set(subdomains)))

        print(f"{colors.GRAY}Done for {domain}, results: {len(subdomains)}{colors.RESET}")

        return subdomains

    except requests.Timeout:
        print(f"{colors.YELLOW}⏰ Timeout for {domain}{colors.RESET}")
        return []
    except requests.ConnectionError:
        print(f"{colors.RED}❌ Connection error for {domain}{colors.RESET}")
        return []
    except Exception as e:
        print(f"{colors.RED}❌ Error: {e}{colors.RESET}")
        return []


def filter_subdomains(subs: list, domain: str) -> list:
    """
    Filter subdomains that belong to the target domain.
    """
    pattern = r'\.?\s*' + re.escape(domain) + r'$'
    filtered = []

    for sub in subs:
        sub = sub.strip().lower()
        if not sub:
            continue
        clean_sub = sub.lstrip("*.")
        if re.search(pattern, clean_sub, re.IGNORECASE):
            filtered.append(clean_sub)

    return sorted(list(set(filtered)))


def save_abuseipdb_output(program_name: str, data: dict):
    """
    Save scan result to:
    database/<program-name>/enum-output/abuseipdb.json
    """
    safe_name = sanitize_name(program_name)
    output_dir = DATABASE_DIR / safe_name / "enum-output"
    output_file = output_dir / "abuseipdb.json"

    output_dir.mkdir(parents=True, exist_ok=True)

    existing_data = {"scans": []}
    if output_file.exists():
        try:
            with output_file.open("r", encoding="utf-8") as f:
                existing_data = json.load(f)
        except (json.JSONDecodeError, Exception):
            existing_data = {"scans": []}

    existing_data["scans"].append(data)

    with output_file.open("w", encoding="utf-8") as f:
        json.dump(existing_data, f, indent=4, ensure_ascii=False)

    print(f"{colors.GREEN}💾 Scan saved to {output_file}{colors.RESET}")


# =========================
# Main
# =========================

if __name__ == "__main__":
    raw_input = sys.argv[1] if len(sys.argv) > 1 else False

    if raw_input is False:
        print(f"Usage: python3 watch_abuseipdb.py <scope_name | URL>")
        print(f"Examples:")
        print(f"  python3 watch_abuseipdb.py example.com")
        print(f"  python3 watch_abuseipdb.py https://example.com/")
        sys.exit(1)

    # Extract clean domain
    domain = extract_domain(raw_input)
    
    if raw_input != domain:
        print(f"{colors.GRAY}Input: {raw_input}{colors.RESET}")
        print(f"{colors.GRAY}Extracted domain: {domain}{colors.RESET}")

    # Find program by scope
    program = find_program_by_scope(domain)

    if program:
        program_name = program.get("program_name", "unknown")
        print(f"{colors.CYAN}[{current_time()}] running AbuseIPDB module for '{domain}'{colors.RESET}")
        print(f"{colors.CYAN}📦 Program: {program_name}{colors.RESET}")

        subs = abuseipdb_enum(domain)

        if not subs:
            print(f"{colors.YELLOW}[{current_time()}] No results from AbuseIPDB for {domain}{colors.RESET}")
            sys.exit(0)

        valid_subs = filter_subdomains(subs, domain)
        print(f"{colors.GRAY}[{current_time()}] Valid subdomains after filter: {len(valid_subs)}{colors.RESET}")

        scan_data = {
            "timestamp": current_time(),
            "domain": domain,
            "program_name": program_name,
            "source": "abuseipdb",
            "subdomains_count": len(valid_subs),
            "subdomains": valid_subs
        }

        save_abuseipdb_output(program_name, scan_data)

    else:
        print(f"{colors.RED}[{current_time()}] scope '{domain}' does not exist in watchtower{colors.RESET}")
        print(f"{colors.YELLOW}Make sure a program.json with this scope exists in database/<program>/{colors.RESET}")
        sys.exit(1)