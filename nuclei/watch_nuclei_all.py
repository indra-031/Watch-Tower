#!/usr/bin/env python3
"""
WatchTower - Nuclei Module (All Programs)
Runs nuclei on all HTTP services from all programs and saves results to:
database/<program-name>/nuclei/nuclei.json
database/<program-name>/nuclei/lives-nuclei.json
"""

import sys
import os
import subprocess
import re
import tempfile
import json
from datetime import datetime
from pathlib import Path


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


# =========================
# Paths
# =========================

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"
NUCLEI_DIR = BASE_DIR / "nuclei"


# =========================
# Helpers
# =========================

def current_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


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


def run_command_in_bash_realtime(command):
    """
    Run command and print stdout in real-time.
    Also captures all output for later parsing.
    """
    print(f"{colors.GRAY}Executing: {command}{colors.RESET}")
    print(f"{colors.GRAY}Scanning... (this may take a while){colors.RESET}")
    print()
    
    all_output = []
    
    try:
        # Use Popen for real-time output
        process = subprocess.Popen(
            ["bash", "-c", command],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1
        )
        
        # Read stdout line by line
        for line in process.stdout:
            line = line.strip()
            if line:
                all_output.append(line)
                # Print finding in real-time
                try:
                    obj = json.loads(line)
                    severity = obj.get("info", {}).get("severity", "info").upper()
                    name = obj.get("info", {}).get("name", "Unknown")
                    host = obj.get("host", "")
                    
                    if severity in ["CRITICAL", "HIGH"]:
                        color = colors.RED
                    elif severity == "MEDIUM":
                        color = colors.YELLOW
                    elif severity == "LOW":
                        color = colors.GREEN
                    else:
                        color = colors.GRAY
                    
                    print(f"{color}[{severity}]{colors.RESET} {name}")
                    print(f"       Host: {host}")
                except json.JSONDecodeError:
                    # Not JSON, just print the line
                    if "[" in line and "]" in line:
                        print(f"{colors.GRAY}{line}{colors.RESET}")
        
        process.wait()
        
        # Check stderr
        stderr_output = process.stderr.read().strip()
        if stderr_output:
            # Only show important stderr
            for err_line in stderr_output.splitlines()[:5]:
                if "error" in err_line.lower() or "fail" in err_line.lower():
                    print(f"{colors.RED}{err_line}{colors.RESET}")
        
        return "\n".join(all_output)
    
    except Exception as e:
        print(f"{colors.RED}Error: {e}{colors.RESET}")
        return ""


def get_all_programs() -> list:
    """
    Get all programs from database.
    Returns list of dicts with program_name and path.
    """
    if not DATABASE_DIR.exists():
        print(f"{colors.RED}❌ database/ directory not found{colors.RESET}")
        return []

    programs = []
    for program_dir in DATABASE_DIR.iterdir():
        if not program_dir.is_dir():
            continue

        program_file = program_dir / "program.json"
        if not program_file.exists():
            continue

        try:
            with program_file.open("r", encoding="utf-8") as f:
                data = json.load(f)
                programs.append({
                    "program_name": data.get("program_name", program_dir.name),
                    "path": program_dir
                })
        except (json.JSONDecodeError, Exception) as e:
            print(f"{colors.YELLOW}⚠️ Skipping {program_file}: {e}{colors.RESET}")

    return programs


def get_http_urls(program_dir: Path) -> list:
    """
    Load URLs from lives-http.json for a program.
    Looks in: database/<program>/http/lives-http.json
    
    Returns list of URLs.
    """
    lives_file = program_dir / "http" / "lives-http.json"
    
    if not lives_file.exists():
        return []
    
    try:
        with lives_file.open("r", encoding="utf-8") as f:
            lives = json.load(f)
    except (json.JSONDecodeError, Exception):
        return []

    urls = []
    for host, info in lives.items():
        url = info.get("url", "")
        if url:
            urls.append(url)

    return urls


def get_nuclei_config() -> str | None:
    """
    Find nuclei config file.
    """
    local_config = NUCLEI_DIR / "nuclei-public.yaml"
    if local_config.exists():
        return str(local_config)
    
    home_config = Path.home() / "nuclei-config.yaml"
    if home_config.exists():
        return str(home_config)

    return None


def run_nuclei(urls: list, program_name: str) -> list:
    """
    Run nuclei on list of URLs.
    Returns list of parsed JSON results.
    """
    if not urls:
        print(f"{colors.YELLOW}⚠️ No URLs to scan{colors.RESET}")
        return []

    # Create temp file with URLs
    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as temp_file:
        for url in urls:
            temp_file.write(f"{url}\n")
        urls_file = temp_file.name

    # Build command - بدون silent که progress نشون بده
    config_path = get_nuclei_config()
    
    # Use -stats for progress info, -jsonl for output format
    command = f"nuclei -l {urls_file} -jsonl -stats -silent"
    
    if config_path:
        command += f" -config {config_path}"
        print(f"{colors.GRAY}Config: {config_path}{colors.RESET}")
    
    print(f"{colors.CYAN}🎯 Target: {len(urls)} URL(s){colors.RESET}")
    
    output = run_command_in_bash_realtime(command)
    
    # Clean up temp file
    try:
        os.unlink(urls_file)
    except:
        pass

    if not output:
        print(f"{colors.GREEN}✅ No vulnerabilities found!{colors.RESET}")
        return []

    # Parse JSONL output
    results = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            results.append(obj)
        except json.JSONDecodeError:
            continue

    return results


def save_nuclei_output(program_dir: Path, program_name: str, results: list):
    """
    Save nuclei scan results to:
    database/<program-name>/nuclei/nuclei.json
    """
    nuclei_dir = program_dir / "nuclei"
    output_file = nuclei_dir / "nuclei.json"

    nuclei_dir.mkdir(parents=True, exist_ok=True)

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
        "program_name": program_name,
        "source": "nuclei",
        "findings_count": len(results),
        "findings": []
    }

    for obj in results:
        finding = {
            "template": obj.get("template-id", obj.get("template", "")),
            "name": obj.get("info", {}).get("name", ""),
            "severity": obj.get("info", {}).get("severity", ""),
            "host": obj.get("host", ""),
            "matched_at": obj.get("matched-at", ""),
            "url": obj.get("url", obj.get("matched-at", "")),
            "description": obj.get("info", {}).get("description", ""),
            "tags": obj.get("info", {}).get("tags", []),
            "type": obj.get("type", ""),
        }
        scan_entry["findings"].append(finding)

    existing_data["scans"].append(scan_entry)

    # Save
    with output_file.open("w", encoding="utf-8") as f:
        json.dump(existing_data, f, indent=4, ensure_ascii=False)

    print(f"\n{colors.GREEN}💾 Nuclei scan saved to {output_file}{colors.RESET}")


def save_lives_nuclei(program_dir: Path, program_name: str, results: list):
    """
    Save/update master list of nuclei findings.
    Stored in: database/<program-name>/nuclei/lives-nuclei.json
    """
    nuclei_dir = program_dir / "nuclei"
    lives_file = nuclei_dir / "lives-nuclei.json"

    nuclei_dir.mkdir(parents=True, exist_ok=True)

    # Load existing findings
    existing_findings = {}
    if lives_file.exists():
        try:
            with lives_file.open("r", encoding="utf-8") as f:
                existing_findings = json.load(f)
        except (json.JSONDecodeError, Exception):
            existing_findings = {}

    # Update with new findings
    new_count = 0
    for obj in results:
        template_id = obj.get("template-id", obj.get("template", ""))
        host = obj.get("host", "")
        matched = obj.get("matched-at", "")

        if not template_id:
            continue

        key = f"{template_id}||{host}||{matched}"

        if key not in existing_findings:
            new_count += 1

        existing_findings[key] = {
            "template": template_id,
            "name": obj.get("info", {}).get("name", ""),
            "severity": obj.get("info", {}).get("severity", ""),
            "host": host,
            "matched_at": matched,
            "url": obj.get("url", matched),
            "description": obj.get("info", {}).get("description", ""),
            "tags": obj.get("info", {}).get("tags", []),
            "type": obj.get("type", ""),
            "first_seen": existing_findings.get(key, {}).get("first_seen", current_time()),
            "last_seen": current_time()
        }

    # Save
    with lives_file.open("w", encoding="utf-8") as f:
        json.dump(existing_findings, f, indent=4, ensure_ascii=False)

    if new_count:
        print(f"{colors.GREEN}🆕 {new_count} new findings added{colors.RESET}")
    print(f"{colors.CYAN}📋 Total findings for {program_name}: {len(existing_findings)}{colors.RESET}")


# =========================
# Main
# =========================

if __name__ == "__main__":
    print(f"{colors.CYAN}[{current_time()}] WatchTower Nuclei - Scanning All Programs{colors.RESET}")
    print()

    # Get all programs
    programs = get_all_programs()

    if not programs:
        print(f"{colors.RED}❌ No programs found in database{colors.RESET}")
        print(f"{colors.YELLOW}   Run watch_sync_programs.py first{colors.RESET}")
        sys.exit(1)

    print(f"{colors.CYAN}📦 Found {len(programs)} programs{colors.RESET}")

    total_findings = 0

    for program in programs:
        program_name = program["program_name"]
        program_dir = program["path"]

        print(f"\n{colors.BLUE}{'─'*50}{colors.RESET}")
        print(f"{colors.BLUE}🎯 Program: {program_name}{colors.RESET}")
        print(f"{colors.BLUE}{'─'*50}{colors.RESET}")

        # Load URLs from HTTP output
        urls = get_http_urls(program_dir)

        if not urls:
            print(f"{colors.YELLOW}⚠️ No HTTP URLs found for {program_name}. Run watch_httpx.py first.{colors.RESET}")
            continue

        # Run nuclei
        findings = run_nuclei(urls, program_name)

        if not findings:
            print(f"{colors.GREEN}✅ No vulnerabilities found!{colors.RESET}")
            save_nuclei_output(program_dir, program_name, [])
            continue

        # Count by severity
        severity_counts = {}
        for f in findings:
            sev = f.get("info", {}).get("severity", "unknown").lower()
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        print(f"\n{colors.GREEN}✅ Found {len(findings)} issues:{colors.RESET}")
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = severity_counts.get(sev, 0)
            if count:
                if sev == "critical":
                    c = colors.RED
                elif sev == "high":
                    c = colors.YELLOW
                elif sev == "medium":
                    c = colors.BLUE
                else:
                    c = colors.GRAY
                print(f"   {c}{sev}: {count}{colors.RESET}")

        # Save results
        save_nuclei_output(program_dir, program_name, findings)
        save_lives_nuclei(program_dir, program_name, findings)

        total_findings += len(findings)

    # Final summary
    print(f"\n{colors.GREEN}{'='*50}{colors.RESET}")
    print(f"{colors.GREEN}✅ Nuclei scan completed for all programs{colors.RESET}")
    print(f"{colors.GREEN}   Programs scanned: {len(programs)}{colors.RESET}")
    print(f"{colors.GREEN}   Total findings: {total_findings}{colors.RESET}")
    print(f"{colors.GREEN}{'='*50}{colors.RESET}")