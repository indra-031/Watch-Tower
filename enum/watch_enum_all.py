#!/usr/bin/env python3
"""
WatchTower - Enum All Modules
Runs all enumeration modules on all scopes of all programs.
After enumeration, merges all subdomains into all-subdomains.json
with source tracking.

Modules:
  - Subfinder (CLI)
  - CRT.sh (API)
  - AbuseIPDB (API)
  - Chaos (CLI)
  - Wayback Machine (API)
  - GAU (CLI)
"""

import sys
import subprocess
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
ENUM_DIR = BASE_DIR / "enum"


# =========================
# Configuration
# =========================

# List of all enumeration modules
MODULES = [
    {
        "name": "Subfinder",
        "script": "watch_subfinder.py",
        "enabled": True,
        "timeout": 600,
    },
    {
        "name": "CRT.sh",
        "script": "watch_crtsh.py",
        "enabled": True,
        "timeout": 120,
    },
    {
        "name": "AbuseIPDB",
        "script": "watch_abuseipdb.py",
        "enabled": True,
        "timeout": 60,
    },
    {
        "name": "Chaos",
        "script": "watch_chaos.py",
        "enabled": True,
        "timeout": 120,
    },
    {
        "name": "Wayback",
        "script": "watch_wayback.py",
        "enabled": True,
        "timeout": 180,
    },
    {
        "name": "GAU",
        "script": "watch_gau.py",
        "enabled": True,
        "timeout": 180,
    },
    {
        "name": "CRTmon",
        "script": "watch_crtmon.py",
        "enabled": True,
        "timeout": 45,  
    },
]

# Source mapping: output_file -> source_label
SOURCES = {
    "subfinder.json": "subfinder",
    "crtsh.json": "crtsh",
    "abuseipdb.json": "abuseipdb",
    "chaos.json": "chaos",
    "wayback.json": "wayback",
    "gau.json": "gau",
    "crtmon.json": "crtmon",
}

PARALLEL = True
MAX_WORKERS = 3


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


def run_module_script(script_name: str, scope: str, timeout: int = 600) -> bool:
    """
    Run a single enum module script with given scope.
    Returns True if successful.
    """
    script_path = ENUM_DIR / script_name

    if not script_path.exists():
        print(f"     {colors.RED}❌ Script not found: {script_path}{colors.RESET}")
        return False

    print(f"     {colors.WHITE}🔧 {script_name} on {scope}...{colors.RESET}")

    try:
        result = subprocess.run(
            ["python3", str(script_path), scope],
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(ENUM_DIR)
        )

        if result.returncode != 0:
            stderr_lines = result.stderr.strip().splitlines()
            for line in stderr_lines[-3:]:
                print(f"     {colors.RED}{line}{colors.RESET}")
            return False

        # Show last line as summary
        stdout_lines = result.stdout.strip().splitlines()
        if stdout_lines:
            summary = stdout_lines[-1]
            if len(summary) > 120:
                summary = summary[:120] + "..."
            print(f"     {colors.GRAY}{summary}{colors.RESET}")

        return True

    except subprocess.TimeoutExpired:
        print(f"     {colors.YELLOW}⏰ Timeout after {timeout}s{colors.RESET}")
        return False
    except Exception as e:
        print(f"     {colors.RED}❌ Error: {e}{colors.RESET}")
        return False


def get_all_programs() -> list:
    """
    Get all programs from database directory.
    """
    if not DATABASE_DIR.exists():
        print(f"{colors.RED}❌ database/ directory not found{colors.RESET}")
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
                data = json.load(f)
        except (json.JSONDecodeError, Exception) as e:
            print(f"{colors.YELLOW}⚠️ Skipping {program_file}: {e}{colors.RESET}")
            continue

        scopes = [s.strip() for s in data.get("scope", []) if s and s.strip()]
        if scopes:
            programs.append({
                "program_name": data.get("program_name", program_dir.name),
                "scopes": scopes
            })

    return programs


def merge_all_subdomains(program_name: str):
    """
    Collect subdomains from all enum output files and build
    all-subdomains.json with source tracking.

    Reads:  database/<program>/enum-output/*.json
    Writes: database/<program>/enum-output/all-subdomains.json
    """
    safe_name = sanitize_name(program_name)
    enum_dir = DATABASE_DIR / safe_name / "enum-output"
    all_subs_file = enum_dir / "all-subdomains.json"

    # Load existing data
    existing = {}
    if all_subs_file.exists():
        try:
            with all_subs_file.open("r", encoding="utf-8") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                existing = raw
                print(f"     {colors.GRAY}Loaded {len(existing)} existing subdomains{colors.RESET}")
            elif isinstance(raw, list):
                print(f"     {colors.YELLOW}🔄 Old format detected, rebuilding...{colors.RESET}")
                existing = {}
        except (json.JSONDecodeError, Exception):
            existing = {}

    # Scan all source files
    fresh = {}
    new_count = 0

    for file_name, source_label in SOURCES.items():
        source_file = enum_dir / file_name

        if not source_file.exists():
            continue

        try:
            with source_file.open("r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, Exception):
            continue

        for scan in data.get("scans", []):
            domain = scan.get("domain", "unknown")
            timestamp = scan.get("timestamp", "unknown")

            for sub in scan.get("subdomains", []):
                if sub not in fresh:
                    fresh[sub] = {
                        "first_seen": timestamp,
                        "last_seen": timestamp,
                        "sources": {}
                    }

                if timestamp < fresh[sub]["first_seen"]:
                    fresh[sub]["first_seen"] = timestamp
                if timestamp > fresh[sub]["last_seen"]:
                    fresh[sub]["last_seen"] = timestamp

                if source_label not in fresh[sub]["sources"]:
                    fresh[sub]["sources"][source_label] = {
                        "first_seen": timestamp,
                        "last_seen": timestamp,
                        "domain": domain
                    }
                else:
                    src = fresh[sub]["sources"][source_label]
                    if timestamp < src["first_seen"]:
                        src["first_seen"] = timestamp
                    if timestamp > src["last_seen"]:
                        src["last_seen"] = timestamp

    if not fresh:
        print(f"     {colors.YELLOW}⚠️ No subdomains found{colors.RESET}")
        return 0

    # Merge fresh into existing
    for sub, info in fresh.items():
        if sub not in existing:
            new_count += 1
            existing[sub] = info
        else:
            if info["first_seen"] < existing[sub].get("first_seen", info["first_seen"]):
                existing[sub]["first_seen"] = info["first_seen"]
            if info["last_seen"] > existing[sub].get("last_seen", info["last_seen"]):
                existing[sub]["last_seen"] = info["last_seen"]
            for src, src_info in info["sources"].items():
                if src not in existing[sub].get("sources", {}):
                    existing[sub].setdefault("sources", {})[src] = src_info
                else:
                    old_src = existing[sub]["sources"][src]
                    if src_info["first_seen"] < old_src.get("first_seen", src_info["first_seen"]):
                        old_src["first_seen"] = src_info["first_seen"]
                    if src_info["last_seen"] > old_src.get("last_seen", src_info["last_seen"]):
                        old_src["last_seen"] = src_info["last_seen"]

    # Sort
    existing = dict(sorted(existing.items()))

    # Save
    enum_dir.mkdir(parents=True, exist_ok=True)
    with all_subs_file.open("w", encoding="utf-8") as f:
        json.dump(existing, f, indent=4, ensure_ascii=False)

    # Stats
    total = len(existing)
    source_counts = {}
    for sub, info in existing.items():
        for src in info.get("sources", {}):
            source_counts[src] = source_counts.get(src, 0) + 1

    if new_count:
        print(f"     {colors.GREEN}🆕 {new_count} new subdomains{colors.RESET}")
    print(f"     {colors.CYAN}📋 Total unique: {total}{colors.RESET}")
    for src, count in sorted(source_counts.items()):
        print(f"        {colors.GRAY}{src}: {count}{colors.RESET}")
    print(f"     {colors.GREEN}💾 Saved → {all_subs_file}{colors.RESET}")

    return total


def run_scope_modules(scope: str, program_name: str, modules: list) -> dict:
    """
    Run all enabled modules on a single scope.
    Returns {module_name: success_bool}.
    """
    results = {}
    for module in modules:
        if not module.get("enabled", True):
            continue
        success = run_module_script(module["script"], scope, module.get("timeout", 600))
        results[module["name"]] = success
        if success:
            print(f"     {colors.GREEN}✅ {module['name']} done for {scope}{colors.RESET}")
        else:
            print(f"     {colors.YELLOW}⚠️ {module['name']} failed on {scope}{colors.RESET}")
    return results


# =========================
# Main
# =========================

if __name__ == "__main__":
    print(f"{colors.CYAN}[{current_time()}] WatchTower — Enum All{colors.RESET}")
    print()

    programs = get_all_programs()
    if not programs:
        print(f"{colors.RED}❌ No programs found. Run watch_sync_programs.py first.{colors.RESET}")
        sys.exit(1)

    enabled_modules = [m for m in MODULES if m.get("enabled", True)]

    print(f"{colors.CYAN}📦 Programs : {len(programs)}{colors.RESET}")
    print(f"{colors.CYAN}🔧 Modules  : {', '.join(m['name'] for m in enabled_modules)}{colors.RESET}")
    print(f"{colors.CYAN}⚡ Mode     : {'Parallel' if PARALLEL else 'Sequential'}{colors.RESET}")
    if PARALLEL:
        print(f"{colors.CYAN}   Workers : {MAX_WORKERS}{colors.RESET}")
    print()

    total_modules_run = 0
    total_success = 0
    total_failed = 0
    lock = threading.Lock()

    for program in programs:
        program_name = program["program_name"]
        scopes = program["scopes"]

        print(f"{colors.BLUE}{'='*60}{colors.RESET}")
        print(f"{colors.BLUE}🎯 {program_name} — {len(scopes)} scope(s){colors.RESET}")
        print(f"{colors.BLUE}{'='*60}{colors.RESET}")

        if PARALLEL and len(scopes) > 1:
            with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(scopes))) as executor:
                futures = {
                    executor.submit(run_scope_modules, scope, program_name, enabled_modules): scope
                    for scope in scopes
                }
                for future in as_completed(futures):
                    scope = futures[future]
                    try:
                        results = future.result()
                        with lock:
                            for success in results.values():
                                total_modules_run += 1
                                if success:
                                    total_success += 1
                                else:
                                    total_failed += 1
                    except Exception as e:
                        print(f"{colors.RED}❌ Thread error on {scope}: {e}{colors.RESET}")
                        with lock:
                            total_modules_run += len(enabled_modules)
                            total_failed += len(enabled_modules)
        else:
            for i, scope in enumerate(scopes, 1):
                print(f"\n{colors.CYAN}[{i}/{len(scopes)}] {scope}{colors.RESET}")
                results = run_scope_modules(scope, program_name, enabled_modules)
                for success in results.values():
                    total_modules_run += 1
                    if success:
                        total_success += 1
                    else:
                        total_failed += 1

        # Merge all subdomains for this program
        print(f"\n{colors.MAGENTA}🔄 Merging subdomains...{colors.RESET}")
        merge_all_subdomains(program_name)
        print()

    # Final summary
    print(f"{colors.GREEN}{'='*60}{colors.RESET}")
    print(f"{colors.GREEN}✅ Complete{colors.RESET}")
    print(f"{colors.GREEN}   Programs : {len(programs)}{colors.RESET}")
    print(f"{colors.GREEN}   Run      : {total_modules_run}{colors.RESET}")
    print(f"{colors.GREEN}   Success  : {total_success}{colors.RESET}")
    if total_failed:
        print(f"{colors.YELLOW}   Failed   : {total_failed}{colors.RESET}")
    print(f"{colors.GREEN}{'='*60}{colors.RESET}")