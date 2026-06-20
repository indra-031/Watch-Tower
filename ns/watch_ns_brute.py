#!/usr/bin/env python3
"""
WatchTower - DNS Brute-force Module
Performs DNS brute-force using shuffledns + massdns with local wordlists.
Combines static brute-force + dynamic permutation (dnsgen/altdns).
All wordlists must be in ns/brute-files/

Saves results to:
  database/<program>/ns/nsbrute.json
  database/<program>/ns/lives.json
  database/<program>/dns/lives.json
  database/<program>/enum-output/all-subdomains.json

Supports:
  - domain.tld
  - https://domain.tld/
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
    MAGENTA = "\033[95m"
    WHITE = "\033[97m"


# =========================
# Paths
# =========================

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"
NS_DIR = BASE_DIR / "ns"
BRUTE_DIR = NS_DIR / "brute-files"


# =========================
# Helpers
# =========================

def current_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def extract_domain(raw_input: str) -> str:
    """Extract pure domain from any input format."""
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
    return name.strip().lower().replace(" ", "-").replace("/", "-").replace("\\", "-").replace(":", "-")


def run_command_in_bash(command, timeout=900):
    """Run a shell command. Returns True if successful, False otherwise."""
    try:
        print(f"     {colors.GRAY}$ {command[:120]}...{colors.RESET}")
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
                    print(f"     {colors.YELLOW}{line[:150]}{colors.RESET}")
            return False
        return True
    except subprocess.TimeoutExpired:
        print(f"     {colors.YELLOW}⏰ Timeout{colors.RESET}")
        return False
    except Exception as e:
        print(f"     {colors.RED}❌ {e}{colors.RESET}")
        return False


def find_program_by_scope(scope_name: str) -> dict | None:
    """Search all program.json files for matching scope."""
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
        except:
            continue
        scopes = data.get("scope", []) + data.get("ooscope", [])
        if scope_name in scopes:
            return data
        for scope in scopes:
            clean_scope = scope.lstrip("*.").lower()
            if scope_name == clean_scope or scope_name.endswith("." + clean_scope):
                return data
    return None


def get_resolvers_file() -> str:
    """Find resolvers file - check brute-files first."""
    brute_resolvers = BRUTE_DIR / "resolvers.txt"
    if brute_resolvers.exists():
        return str(brute_resolvers)

    local = NS_DIR / "resolvers.txt"
    if local.exists():
        return str(local)

    home = Path.home() / ".resolvers.txt"
    if home.exists():
        return str(home)

    return "8.8.8.8,1.1.1.1"


def find_massdns() -> str:
    """Find massdns binary."""
    try:
        result = subprocess.run(["which", "massdns"], capture_output=True, text=True)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except:
        pass
    for path in ["/usr/bin/massdns", "/usr/local/bin/massdns", str(Path.home() / "go/bin/massdns")]:
        if os.path.exists(path):
            return path
    return "massdns"


# =========================
# Core
# =========================

def ns_brute(domain: str) -> list:
    """
    Perform DNS brute-force on a domain using local wordlists.
    Returns list of discovered subdomains.
    """
    resolvers = get_resolvers_file()
    massdns_bin = find_massdns()

    # Local wordlist paths
    local_best = BRUTE_DIR / "best-dns-wordlist.txt"
    local_2m = BRUTE_DIR / "2m-subdomains.txt"
    local_4lower = BRUTE_DIR / "4_lower.txt"
    local_dnsgen = BRUTE_DIR / "dnsgen-words.txt"
    local_altdns = BRUTE_DIR / "altdns-words.txt"

    with tempfile.TemporaryDirectory(prefix="wt_brute_") as tmpdir:
        tmp = Path(tmpdir)

        best_dns = tmp / "best-dns.txt"
        subdomains_2m = tmp / "2m-subdomains.txt"
        crunch_out = tmp / "crunch.txt"
        static_words = tmp / "static-words.txt"
        domain_static = tmp / "domain-static.txt"
        dns_brute_out = tmp / "dns-brute.txt"
        dnsgen_words = tmp / "dnsgen-words.txt"
        altdns_words = tmp / "altdns-words.txt"
        merged_words = tmp / "merged-words.txt"
        domain_dnsgen = tmp / "domain-dnsgen.txt"

        all_found = set()

        # =============================================
        # Phase 1: Static Brute-force
        # =============================================
        print(f"\n{colors.MAGENTA}{'─'*50}{colors.RESET}")
        print(f"{colors.MAGENTA}🔨 Phase 1: Static Brute-force{colors.RESET}")
        print(f"{colors.MAGENTA}{'─'*50}{colors.RESET}")

        # Copy local wordlists to temp
        for src, dst in [(local_best, best_dns), (local_2m, subdomains_2m), (local_4lower, crunch_out)]:
            if src.exists():
                run_command_in_bash(f"cp {src} {dst}")
            else:
                print(f"     {colors.YELLOW}⚠️ {src.name} not found, skipping{colors.RESET}")
                run_command_in_bash(f"touch {dst}")

        # Merge and prepare static wordlist
        run_command_in_bash(f"cat {best_dns} {subdomains_2m} {crunch_out} 2>/dev/null | sort -u > {static_words}")
        run_command_in_bash(f"awk -v d={domain} '{{print $0\".\"d}}' {static_words} > {domain_static}")

        # Run shuffledns on static wordlist
        if domain_static.exists() and domain_static.stat().st_size > 0:
            word_count = len(domain_static.read_text().splitlines())
            print(f"     {colors.CYAN}📋 Static wordlist: {word_count:,} entries{colors.RESET}")

            run_command_in_bash(
                f"shuffledns -l {domain_static} -d {domain} "
                f"-r {resolvers} -m {massdns_bin} "
                f"-mode resolve -t 50 -silent "
                f"> {dns_brute_out} 2>/dev/null"
            )

            if dns_brute_out.exists():
                found = set(dns_brute_out.read_text().splitlines())
                all_found.update(found)
                print(f"     {colors.GREEN}✅ Static brute found: {len(found)} subdomains{colors.RESET}")
        else:
            print(f"     {colors.YELLOW}⚠️ Empty wordlist, skipping static brute{colors.RESET}")

        # =============================================
        # Phase 2: Dynamic Permutation
        # =============================================
        print(f"\n{colors.MAGENTA}{'─'*50}{colors.RESET}")
        print(f"{colors.MAGENTA}🔨 Phase 2: Dynamic Permutation{colors.RESET}")
        print(f"{colors.MAGENTA}{'─'*50}{colors.RESET}")

        # Copy permutation wordlists
        for src, dst in [(local_dnsgen, dnsgen_words), (local_altdns, altdns_words)]:
            if src.exists():
                run_command_in_bash(f"cp {src} {dst}")
            else:
                print(f"     {colors.YELLOW}⚠️ {src.name} not found, skipping{colors.RESET}")
                run_command_in_bash(f"touch {dst}")

        run_command_in_bash(f"cat {dnsgen_words} {altdns_words} 2>/dev/null | sort -u > {merged_words}")

        # Get base subdomains for permutation
        temp_subs = tmp / "temp-subs.txt"
        run_command_in_bash(f"subfinder -d {domain} -all -silent 2>/dev/null > {temp_subs}")
        if dns_brute_out.exists():
            run_command_in_bash(f"cat {dns_brute_out} >> {temp_subs} 2>/dev/null")

        # Run dnsgen
        if temp_subs.exists() and merged_words.exists():
            run_command_in_bash(f"cat {temp_subs} 2>/dev/null | sort -u | dnsgen -w {merged_words} 2>/dev/null > {domain_dnsgen}")

        # Run shuffledns on dnsgen output
        if domain_dnsgen.exists() and domain_dnsgen.stat().st_size > 0:
            gen_count = len(domain_dnsgen.read_text().splitlines())
            print(f"     {colors.CYAN}📋 Generated permutations: {gen_count:,} entries{colors.RESET}")

            run_command_in_bash(
                f"shuffledns -l {domain_dnsgen} -d {domain} "
                f"-r {resolvers} -m {massdns_bin} "
                f"-mode resolve -t 50 -silent "
                f"2>/dev/null | anew {dns_brute_out}"
            )

            if dns_brute_out.exists():
                found = set(dns_brute_out.read_text().splitlines())
                new_found = found - all_found
                all_found = found
                print(f"     {colors.GREEN}✅ Dynamic brute found: {len(new_found)} new subdomains{colors.RESET}")

        # Filter valid subdomains
        valid = filter_subdomains(list(all_found), domain)
        print(f"\n     {colors.CYAN}📋 Total valid subdomains: {len(valid)}{colors.RESET}")

        return valid


def filter_subdomains(subs: list, domain: str) -> list:
    """Filter subdomains belonging to target domain."""
    pattern = r'\.?\s*' + re.escape(domain) + r'$'
    filtered = []
    for sub in subs:
        sub = sub.strip().lower()
        if not sub or '*' in sub:
            continue
        if re.search(pattern, sub, re.IGNORECASE):
            filtered.append(sub)
    return sorted(list(set(filtered)))


def save_results(program_name: str, domain: str, subdomains: list):
    """Save ns_brute results to all relevant JSON files."""
    safe_name = sanitize_name(program_name)
    timestamp = current_time()

    # 1. ns/nsbrute.json
    ns_dir = DATABASE_DIR / safe_name / "ns"
    ns_dir.mkdir(parents=True, exist_ok=True)
    nsbrute_file = ns_dir / "nsbrute.json"
    existing = json.loads(nsbrute_file.read_text()) if nsbrute_file.exists() else {"scans": []}
    existing["scans"].append({
        "timestamp": timestamp, "domain": domain, "program_name": program_name,
        "source": "ns_brute", "subdomains_count": len(subdomains), "subdomains": sorted(subdomains)
    })
    nsbrute_file.write_text(json.dumps(existing, indent=4, ensure_ascii=False))
    print(f"     {colors.GREEN}💾 nsbrute.json → {nsbrute_file}{colors.RESET}")

    # 2. ns/lives.json
    ns_lives_file = ns_dir / "lives.json"
    ns_lives = json.loads(ns_lives_file.read_text()) if ns_lives_file.exists() else {}
    new_count = 0
    for sub in subdomains:
        if sub not in ns_lives:
            ns_lives[sub] = {"domain": domain, "first_seen": timestamp, "last_seen": timestamp, "source": "ns_brute"}
            new_count += 1
        else:
            ns_lives[sub]["last_seen"] = timestamp
    ns_lives_file.write_text(json.dumps(ns_lives, indent=4, ensure_ascii=False))
    if new_count: print(f"     {colors.GREEN}🆕 {new_count} new to ns/lives.json{colors.RESET}")
    print(f"     {colors.CYAN}📋 ns/lives.json: {len(ns_lives)} total{colors.RESET}")

    # 3. dns/lives.json
    dns_dir = DATABASE_DIR / safe_name / "dns"
    dns_dir.mkdir(parents=True, exist_ok=True)
    dns_lives_file = dns_dir / "lives.json"
    dns_lives = json.loads(dns_lives_file.read_text()) if dns_lives_file.exists() else {}
    new_dns = 0
    for sub in subdomains:
        if sub not in dns_lives:
            dns_lives[sub] = {"domain": domain, "ips": [], "cname": "", "last_seen": timestamp}
            new_dns += 1
        else:
            dns_lives[sub]["last_seen"] = timestamp
    dns_lives_file.write_text(json.dumps(dns_lives, indent=4, ensure_ascii=False))
    if new_dns: print(f"     {colors.GREEN}🆕 {new_dns} new to dns/lives.json{colors.RESET}")
    print(f"     {colors.CYAN}📋 dns/lives.json: {len(dns_lives)} total{colors.RESET}")

    # 4. all-subdomains.json
    enum_dir = DATABASE_DIR / safe_name / "enum-output"
    enum_dir.mkdir(parents=True, exist_ok=True)
    all_subs_file = enum_dir / "all-subdomains.json"
    all_subs = {}
    if all_subs_file.exists():
        try:
            raw = json.loads(all_subs_file.read_text())
            if isinstance(raw, dict): all_subs = raw
        except: pass
    new_all = 0
    for sub in subdomains:
        if sub not in all_subs:
            all_subs[sub] = {"first_seen": timestamp, "last_seen": timestamp, "sources": {}}
            new_all += 1
        else:
            all_subs[sub]["last_seen"] = timestamp
        all_subs[sub]["sources"]["ns_brute"] = {
            "first_seen": all_subs[sub]["sources"].get("ns_brute", {}).get("first_seen", timestamp),
            "last_seen": timestamp, "domain": domain
        }
    all_subs_file.write_text(json.dumps(dict(sorted(all_subs.items())), indent=4, ensure_ascii=False))
    if new_all: print(f"     {colors.GREEN}🆕 {new_all} new to all-subdomains.json{colors.RESET}")
    print(f"     {colors.CYAN}📋 all-subdomains.json: {len(all_subs)} total{colors.RESET}")


# =========================
# Main
# =========================

if __name__ == "__main__":
    raw_input = sys.argv[1] if len(sys.argv) > 1 else False

    if raw_input is False:
        print(f"Usage: python3 watch_ns_brute.py <scope_name | URL>")
        print(f"Examples:")
        print(f"  python3 watch_ns_brute.py example.com")
        print(f"  python3 watch_ns_brute.py https://example.com/")
        print(f"")
        print(f"Requirements:")
        print(f"  - massdns, shuffledns, dnsgen")
        print(f"  - Wordlists in ns/brute-files/")
        sys.exit(1)

    domain = extract_domain(raw_input)
    if raw_input != domain:
        print(f"{colors.GRAY}Input: {raw_input}{colors.RESET}")
        print(f"{colors.GRAY}Domain: {domain}{colors.RESET}")

    program = find_program_by_scope(domain)

    if program:
        program_name = program.get("program_name", "unknown")
        print(f"{colors.CYAN}[{current_time()}] DNS Brute-force for '{domain}'{colors.RESET}")
        print(f"{colors.CYAN}📦 Program: {program_name}{colors.RESET}")

        subs = ns_brute(domain)

        if subs:
            save_results(program_name, domain, subs)
            print(f"\n{colors.GREEN}{'='*50}{colors.RESET}")
            print(f"{colors.GREEN}✅ DNS Brute-force completed{colors.RESET}")
            print(f"{colors.GREEN}   Domain: {domain}{colors.RESET}")
            print(f"{colors.GREEN}   Found:  {len(subs)} subdomains{colors.RESET}")
            print(f"{colors.GREEN}{'='*50}{colors.RESET}")
        else:
            print(f"{colors.YELLOW}⚠️ No subdomains found{colors.RESET}")
    else:
        print(f"{colors.RED}[{current_time()}] scope '{domain}' does not exist in watchtower{colors.RESET}")
        sys.exit(1)