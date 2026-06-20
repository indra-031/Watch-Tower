#!/usr/bin/env python3
"""
WatchTower - HTTPX Module
Runs httpx on live hosts from DNS output and saves results to:
database/<program-name>/http/httpx.json
database/<program-name>/http/lives-http.json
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
            timeout=30  # 30 seconds per host
        )

        if result.returncode != 0:
            if result.stderr.strip():
                print(f"{colors.YELLOW}Error occurred:{colors.RESET} {result.stderr[:200]}")
            return ""

        return result.stdout.strip()
    
    except subprocess.TimeoutExpired:
        print(f"{colors.YELLOW}⏰ Command timed out{colors.RESET}")
        return ""
    except subprocess.CalledProcessError as exc:
        print(f"{colors.RED}Status: FAIL{colors.RESET} {exc.returncode}")
        return ""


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


def get_live_hosts(program_name: str, domain: str) -> list:
    """
    Load live hosts from lives.json for the given domain.
    Looks in: database/<program-name>/dns/lives.json
    
    Returns list of hostnames.
    """
    safe_name = sanitize_name(program_name)
    lives_file = DATABASE_DIR / safe_name / "dns" / "lives.json"
    
    if not lives_file.exists():
        print(f"{colors.YELLOW}⚠️ No lives.json found for program '{program_name}'{colors.RESET}")
        print(f"{colors.YELLOW}   Expected: {lives_file}{colors.RESET}")
        print(f"{colors.YELLOW}   Run watch_ns.py first{colors.RESET}")
        return []
    
    try:
        with lives_file.open("r", encoding="utf-8") as f:
            lives = json.load(f)
    except (json.JSONDecodeError, Exception) as e:
        print(f"{colors.RED}❌ Error reading lives.json: {e}{colors.RESET}")
        return []

    # Filter hosts belonging to this domain
    hosts = []
    for host, info in lives.items():
        if info.get("domain") == domain:
            hosts.append(host)

    if not hosts:
        print(f"{colors.YELLOW}⚠️ No live hosts found for domain '{domain}'{colors.RESET}")
        return []

    print(f"{colors.CYAN}📋 Loaded {len(hosts)} live hosts for {domain}{colors.RESET}")
    return hosts


def run_httpx(hosts: list, domain: str) -> list:
    """
    Run httpx on each live host.
    Returns list of parsed JSON results.
    """
    if not hosts:
        print(f"{colors.YELLOW}⚠️ No hosts to probe{colors.RESET}")
        return []

    results = []
    total = len(hosts)
    
    for i, host in enumerate(hosts, 1):
        print(f"{colors.GRAY}[{i}/{total}] Probing: {host}{colors.RESET}")
        
        command = (
            f"echo {host} | httpx -silent -json -favicon -fhr -tech-detect -irh "
            f"-include-chain -timeout 5 -retries 3 -threads 5 -rate-limit 5 "
            f"-ports 443 -extract-fqdn "
            f"-H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            f"(KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36' "
            f"-H 'Referer: https://{host}' "
        )
        
        output = run_command_in_bash(command)
        
        if output:
            try:
                json_obj = json.loads(output)
                results.append(json_obj)
            except json.JSONDecodeError:
                print(f"{colors.YELLOW}⚠️ Invalid JSON from httpx for {host}{colors.RESET}")

    print(f"{colors.GREEN}✅ Probed {len(results)}/{total} hosts successfully{colors.RESET}")
    
    return results


def save_httpx_output(program_name: str, domain: str, results: list):
    """
    Save HTTPX scan results to:
    database/<program-name>/http/httpx.json
    """
    safe_name = sanitize_name(program_name)
    http_dir = DATABASE_DIR / safe_name / "http"
    output_file = http_dir / "httpx.json"

    http_dir.mkdir(parents=True, exist_ok=True)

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
        "source": "httpx",
        "hosts_count": len(results),
        "hosts": []
    }

    for obj in results:
        host_entry = {
            "host": obj.get("host", obj.get("url", "")),
            "url": obj.get("url", ""),
            "final_url": obj.get("final_url", ""),
            "ips": obj.get("a", []),
            "status_code": obj.get("status_code", ""),
            "title": obj.get("title", ""),
            "tech": obj.get("tech", []),
            "favicon": obj.get("favicon", ""),
            "headers": obj.get("header", {}),
            "webserver": obj.get("webserver", ""),
            "content_type": obj.get("content_type", ""),
            "content_length": obj.get("content_length", ""),
        }
        scan_entry["hosts"].append(host_entry)

    existing_data["scans"].append(scan_entry)

    # Save
    with output_file.open("w", encoding="utf-8") as f:
        json.dump(existing_data, f, indent=4, ensure_ascii=False)

    print(f"{colors.GREEN}💾 HTTPX scan saved to {output_file}{colors.RESET}")


def save_lives_http(program_name: str, domain: str, results: list):
    """
    Save/update master list of HTTP services.
    Stored in: database/<program-name>/http/lives-http.json
    """
    safe_name = sanitize_name(program_name)
    http_dir = DATABASE_DIR / safe_name / "http"
    lives_file = http_dir / "lives-http.json"

    http_dir.mkdir(parents=True, exist_ok=True)

    # Load existing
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
        host = obj.get("host", obj.get("url", ""))
        
        # Extract host from URL if needed
        if not host:
            url = obj.get("url", "")
            if url:
                parsed = urlparse(url)
                host = parsed.hostname or url

        if not host:
            continue

        if host not in existing_lives:
            new_count += 1

        existing_lives[host] = {
            "domain": domain,
            "url": obj.get("url", ""),
            "final_url": obj.get("final_url", ""),
            "ips": obj.get("a", []),
            "status_code": obj.get("status_code", ""),
            "title": obj.get("title", ""),
            "tech": obj.get("tech", []),
            "favicon": obj.get("favicon", ""),
            "webserver": obj.get("webserver", ""),
            "content_type": obj.get("content_type", ""),
            "content_length": obj.get("content_length", ""),
            "last_seen": current_time()
        }

    # Save
    with lives_file.open("w", encoding="utf-8") as f:
        json.dump(existing_lives, f, indent=4, ensure_ascii=False)

    print(f"{colors.GREEN}🆕 {new_count} new HTTP services added{colors.RESET}")
    print(f"{colors.CYAN}📋 Total HTTP services for {program_name}: {len(existing_lives)}{colors.RESET}")


# =========================
# Main
# =========================

if __name__ == "__main__":
    raw_input = sys.argv[1] if len(sys.argv) > 1 else False

    if raw_input is False:
        print(f"Usage: python3 watch_httpx.py <scope_name | URL>")
        print(f"Examples:")
        print(f"  python3 watch_httpx.py example.com")
        print(f"  python3 watch_httpx.py https://example.com/")
        sys.exit(1)

    # Extract clean domain
    domain = extract_domain(raw_input)
    
    if raw_input != domain:
        print(f"{colors.GRAY}Input: {raw_input}{colors.RESET}")
        print(f"{colors.GRAY}Extracted domain: {domain}{colors.RESET}")

    # Find program by scope
    program = find_program_by_scope(domain)

    if not program:
        print(f"{colors.RED}[{current_time()}] domain '{domain}' does not exist in watchtower{colors.RESET}")
        print(f"{colors.YELLOW}Make sure a program.json with this scope exists{colors.RESET}")
        sys.exit(1)

    program_name = program.get("program_name", "unknown")
    print(f"{colors.CYAN}[{current_time()}] running HTTPX module for '{domain}'{colors.RESET}")
    print(f"{colors.CYAN}📦 Program: {program_name}{colors.RESET}")

    # Load live hosts from DNS output
    hosts = get_live_hosts(program_name, domain)

    if not hosts:
        print(f"{colors.YELLOW}[{current_time()}] No live hosts to probe. Run watch_ns.py first.{colors.RESET}")
        sys.exit(0)

    # Run httpx on live hosts
    httpx_results = run_httpx(hosts, domain)

    if not httpx_results:
        print(f"{colors.YELLOW}[{current_time()}] No HTTP responses for {domain}{colors.RESET}")
        sys.exit(0)

    # Save results
    save_httpx_output(program_name, domain, httpx_results)
    save_lives_http(program_name, domain, httpx_results)

    # Print summary
    safe_name = sanitize_name(program_name)
    print(f"\n{colors.GREEN}{'='*50}{colors.RESET}")
    print(f"{colors.GREEN}✅ HTTPX scan completed for {domain}{colors.RESET}")
    print(f"{colors.GREEN}   Program: {program_name}{colors.RESET}")
    print(f"{colors.GREEN}   Probed hosts: {len(hosts)}{colors.RESET}")
    print(f"{colors.GREEN}   Responsive: {len(httpx_results)}{colors.RESET}")
    print(f"{colors.GREEN}   Output: {DATABASE_DIR / safe_name / 'http' / 'httpx.json'}{colors.RESET}")
    print(f"{colors.GREEN}   Lives:  {DATABASE_DIR / safe_name / 'http' / 'lives-http.json'}{colors.RESET}")
    print(f"{colors.GREEN}{'='*50}{colors.RESET}")