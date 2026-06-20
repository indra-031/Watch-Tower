#!/usr/bin/env python3
"""
WatchTower - HTTP All Modules
Runs httpx on all live hosts from all programs.
Reads from: database/<program>/dns/lives.json
Saves to:   database/<program>/http/httpx.json
            database/<program>/http/lives-http.json
"""

import sys
import subprocess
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
    MAGENTA = "\033[95m"
    WHITE = "\033[97m"


# =========================
# Paths
# =========================

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"


# =========================
# Configuration
# =========================

HTTPX_TIMEOUT_PER_HOST = 8


# =========================
# Helpers
# =========================

def current_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def run_httpx_batch(hosts: list) -> list:
    """
    Run httpx on a batch of hosts using -l file.
    This lets httpx handle parallelism internally.
    Returns list of parsed JSON results.
    """
    if not hosts:
        return []

    # Create temp file
    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
        for host in hosts:
            f.write(f"{host}\n")
        hosts_file = f.name

    total_timeout = max(30, len(hosts) * HTTPX_TIMEOUT_PER_HOST)

    # Simpler httpx command - just probe HTTPS (443) with single retry
    command = (
        f"httpx -l {hosts_file} "
        f"-silent -json -favicon -tech-detect "
        f"-timeout 5 -retries 1 "
        f"-ports 443 "
        f"-H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        f"(KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36' "
    )

    print(f"     {colors.GRAY}Running: httpx -l hosts.txt -ports 443 ...{colors.RESET}")

    try:
        result = subprocess.run(
            ["bash", "-c", command],
            capture_output=True,
            text=True,
            timeout=total_timeout
        )

        # Cleanup
        Path(hosts_file).unlink(missing_ok=True)

        # Check stderr
        stderr = result.stderr.strip()
        if stderr:
            for line in stderr.splitlines()[:5]:
                print(f"     {colors.YELLOW}{line[:120]}{colors.RESET}")

        output = result.stdout.strip()
        if not output:
            print(f"     {colors.YELLOW}⚠️ httpx returned empty output{colors.RESET}")
            return []

        # Parse JSONL
        parsed = []
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                parsed.append(obj)
            except json.JSONDecodeError:
                continue

        return parsed

    except subprocess.TimeoutExpired:
        print(f"     {colors.YELLOW}⏰ Batch timeout after {total_timeout}s{colors.RESET}")
        Path(hosts_file).unlink(missing_ok=True)
        return []
    except Exception as e:
        print(f"     {colors.RED}❌ {e}{colors.RESET}")
        Path(hosts_file).unlink(missing_ok=True)
        return []


def get_all_programs() -> list:
    """
    Get all programs with live hosts.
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

        lives_file = program_dir / "dns" / "lives.json"
        if not lives_file.exists():
            continue

        try:
            with lives_file.open("r", encoding="utf-8") as f:
                lives = json.load(f)
        except (json.JSONDecodeError, Exception):
            continue

        if not lives:
            continue

        # Group by domain
        domains = {}
        for host, info in lives.items():
            domain = info.get("domain", "unknown")
            if domain not in domains:
                domains[domain] = []
            domains[domain].append(host)

        programs.append({
            "program_name": program_name,
            "domains": domains,
            "path": program_dir
        })

    return programs


def save_outputs(program_path: Path, domain: str, results: list):
    """
    Save httpx.json and lives-http.json
    """
    http_dir = program_path / "http"
    http_dir.mkdir(parents=True, exist_ok=True)

    # --- httpx.json ---
    output_file = http_dir / "httpx.json"
    existing = {"scans": []}
    if output_file.exists():
        try:
            with output_file.open("r", encoding="utf-8") as f:
                existing = json.load(f)
        except:
            pass

    hosts_list = []
    for obj in results:
        url = obj.get("url", "")
        host = obj.get("host", "")
        if not host and url:
            host = urlparse(url).hostname or url
        hosts_list.append({
            "host": host,
            "url": url,
            "final_url": obj.get("final_url", ""),
            "ips": obj.get("a", []),
            "status_code": obj.get("status_code", ""),
            "title": obj.get("title", ""),
            "tech": obj.get("tech", []),
            "favicon": obj.get("favicon", ""),
            "webserver": obj.get("webserver", ""),
            "content_type": obj.get("content_type", ""),
            "content_length": obj.get("content_length", ""),
        })

    existing["scans"].append({
        "timestamp": current_time(),
        "domain": domain,
        "source": "httpx",
        "hosts_count": len(results),
        "hosts": hosts_list
    })

    with output_file.open("w", encoding="utf-8") as f:
        json.dump(existing, f, indent=4, ensure_ascii=False)

    # --- lives-http.json ---
    lives_file = http_dir / "lives-http.json"
    existing_lives = {}
    if lives_file.exists():
        try:
            with lives_file.open("r", encoding="utf-8") as f:
                existing_lives = json.load(f)
        except:
            pass

    new_count = 0
    for obj in results:
        url = obj.get("url", "")
        host = obj.get("host", "")
        if not host and url:
            host = urlparse(url).hostname or url
        if not host:
            continue

        if host not in existing_lives:
            new_count += 1

        existing_lives[host] = {
            "domain": domain,
            "url": url,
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

    with lives_file.open("w", encoding="utf-8") as f:
        json.dump(existing_lives, f, indent=4, ensure_ascii=False)

    print(f"     {colors.GREEN}💾 Saved{colors.RESET}")
    if new_count:
        print(f"     {colors.GREEN}🆕 {new_count} new{colors.RESET}")
    print(f"     {colors.CYAN}📋 Total HTTP: {len(existing_lives)}{colors.RESET}")


# =========================
# Main
# =========================

if __name__ == "__main__":
    print(f"{colors.CYAN}[{current_time()}] WatchTower — HTTP All{colors.RESET}")
    print()

    programs = get_all_programs()

    if not programs:
        print(f"{colors.RED}❌ No programs with live hosts.{colors.RESET}")
        print(f"{colors.YELLOW}   Run watch_ns_all.py first.{colors.RESET}")
        sys.exit(1)

    print(f"{colors.CYAN}📦 Programs : {len(programs)}{colors.RESET}")
    print()

    for program in programs:
        program_name = program["program_name"]
        domains = program["domains"]

        for domain, hosts in domains.items():
            print(f"{colors.BLUE}{'─'*50}{colors.RESET}")
            print(f"{colors.BLUE}🌐 {domain} — {len(hosts)} host(s){colors.RESET}")
            print(f"{colors.BLUE}{'─'*50}{colors.RESET}")

            results = run_httpx_batch(hosts)

            if results:
                for obj in results:
                    host = obj.get("host", "?")
                    status = obj.get("status_code", "?")
                    title = obj.get("title", "")[:60]
                    print(f"     {colors.GREEN}[✓] {host} → {status} {title}{colors.RESET}")
                print(f"     {colors.GREEN}✅ {len(results)}/{len(hosts)} responsive{colors.RESET}")
            else:
                print(f"     {colors.YELLOW}⚠️ 0/{len(hosts)} responsive{colors.RESET}")

            save_outputs(program["path"], domain, results)
            print()

    print(f"{colors.GREEN}{'='*50}{colors.RESET}")
    print(f"{colors.GREEN}✅ Complete{colors.RESET}")
    print(f"{colors.GREEN}{'='*50}{colors.RESET}")