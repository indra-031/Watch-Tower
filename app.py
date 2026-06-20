#!/usr/bin/env python3
"""
WatchTower - Web UI
Flask-based dashboard for browsing enumeration data.
All data is read from JSON files. No database required.

Routes:
  /                              - Dashboard
  /programs                      - Programs page
  /subdomains                    - All subdomains
  /live-subdomains               - Live subdomains
  /fresh-live-subdomains         - Fresh live subdomains
  /http-assets                   - HTTP assets
  /fresh-http-assets             - Fresh HTTP assets
  /nuclei                        - Nuclei findings
  /api/*                         - JSON API endpoints
"""

from flask import Flask, jsonify, render_template, request
from pathlib import Path
from datetime import datetime, timedelta
import json
from flask import send_file

app = Flask(__name__)

# =========================
# Paths
# =========================

BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
UI_DIR = BASE_DIR / "ui"


# =========================
# Helpers
# =========================

def get_all_programs():
    """Get list of all program names."""
    if not DATABASE_DIR.exists():
        return []
    programs = []
    for d in DATABASE_DIR.iterdir():
        if d.is_dir() and (d / "program.json").exists():
            programs.append(d.name)
    return sorted(programs)


def load_json(path: Path):
    """Safely load a JSON file."""
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except:
        return {}


def load_program(program_name: str):
    """Load program.json."""
    return load_json(DATABASE_DIR / program_name / "program.json")


def load_all_subdomains(program_name: str):
    """Load all-subdomains.json."""
    return load_json(DATABASE_DIR / program_name / "enum-output" / "all-subdomains.json")


def load_lives(program_name: str):
    """Load lives.json (DNS)."""
    return load_json(DATABASE_DIR / program_name / "dns" / "lives.json")


def load_lives_http(program_name: str):
    """Load lives-http.json."""
    return load_json(DATABASE_DIR / program_name / "http" / "lives-http.json")


def load_nuclei(program_name: str):
    """Load lives-nuclei.json."""
    return load_json(DATABASE_DIR / program_name / "nuclei" / "lives-nuclei.json")


def is_fresh(timestamp_str: str, hours: int = 24) -> bool:
    """Check if a timestamp is within the last N hours."""
    if not timestamp_str or timestamp_str == "unknown":
        return False
    try:
        ts = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")
        return (datetime.now() - ts) <= timedelta(hours=hours)
    except:
        return False


def get_source_stats(program_name: str) -> dict:
    """Get statistics about subdomain sources."""
    all_subs = load_all_subdomains(program_name)
    stats = {}
    for sub, info in all_subs.items():
        for src in info.get("sources", {}):
            stats[src] = stats.get(src, 0) + 1
    return stats


def get_global_stats():
    """Get overall statistics for dashboard."""
    programs_list = get_all_programs()
    stats = {
        "programs": len(programs_list),
        "total_subdomains": 0,
        "total_lives": 0,
        "total_http": 0,
        "total_nuclei": 0,
        "programs": len(programs_list),
    }
    programs_data = []

    for p_name in programs_list:
        prog = load_program(p_name)
        all_subs = load_all_subdomains(p_name)
        lives = load_lives(p_name)
        lives_http = load_lives_http(p_name)
        nuclei = load_nuclei(p_name)
        sources = get_source_stats(p_name)

        subs_count = len(all_subs)
        lives_count = len(lives)
        http_count = len(lives_http)
        nuclei_count = len(nuclei)

        stats["total_subdomains"] += subs_count
        stats["total_lives"] += lives_count
        stats["total_http"] += http_count
        stats["total_nuclei"] += nuclei_count

        programs_data.append({
            "name": p_name,
            "scopes": prog.get("scope", []),
            "subdomains_count": subs_count,
            "lives_count": lives_count,
            "http_count": http_count,
            "nuclei_count": nuclei_count,
            "sources": sources,
        })

    return stats, programs_data


# =========================
# Log Requests
# =========================

@app.before_request
def log_request():
    """Log all incoming requests."""
    ip = request.headers.get('X-Forwarded-For', request.remote_addr)
    print(f"🏰 {ip} → {request.method} {request.path}")


# =========================
# Page Routes (HTML)
# =========================

@app.route('/')
def home():
    """Dashboard home page."""
    stats, programs = get_global_stats()
    return render_template('index.html', stats=stats, programs=programs)


@app.route('/programs')
def programs_page():
    """Programs page."""
    return render_template('programs.html')

@app.route('/portscan')
def portscan_page():
    return render_template('portscan.html')

@app.route('/screenshots')
def screenshots_page():
    return render_template('screenshots.html')

@app.route('/api/portscan/<program_name>')
def api_portscan(program_name):
    ps_file = DATABASE_DIR / program_name / "portscan" / "lives-portscan.json"
    if not ps_file.exists():
        return jsonify({"hosts": []})
    lives = load_json(ps_file)
    hosts = [{"host": h, "ports": info.get("ports",[]), "last_seen": info.get("last_seen","")} for h,info in lives.items()]
    return jsonify({"program": program_name, "count": len(hosts), "hosts": sorted(hosts, key=lambda x: x["host"])})

@app.route('/subdomains')
def subdomains_page():
    """All subdomains page."""
    return render_template('subdomains.html')

@app.route('/screenshots/<program>/<filename>')
def serve_screenshot(program, filename):
    ss_path = DATABASE_DIR / program / "screenshots" / filename
    if ss_path.exists():
        return send_file(str(ss_path))
    return "", 404

@app.route('/live-subdomains')
def live_subdomains_page():
    """Live subdomains page."""
    return render_template('live-subdomains.html')


@app.route('/fresh-live-subdomains')
def fresh_live_subdomains_page():
    """Fresh live subdomains page."""
    return render_template('fresh-live-subdomains.html')


@app.route('/http-assets')
def http_assets_page():
    """HTTP assets page."""
    return render_template('http-assets.html')


@app.route('/fresh-http-assets')
def fresh_http_assets_page():
    """Fresh HTTP assets page."""
    return render_template('fresh-http-assets.html')


@app.route('/nuclei')
def nuclei_page():
    """Nuclei findings page."""
    return render_template('nuclei.html')


# =========================
# Legacy Routes (compatibility with old UI links)
# =========================

@app.route('/api/all-programs')
def legacy_all_programs():
    return render_template('programs.html')

@app.route('/api/all-subdomains')
def legacy_all_subdomains():
    return render_template('subdomains.html')

@app.route('/api/all-live-subdomains')
def legacy_all_live():
    return render_template('live-subdomains.html')

@app.route('/api/all-fresh-lives')
def legacy_all_fresh():
    return render_template('fresh-live-subdomains.html')

@app.route('/api/all-http-assets')
def legacy_all_http():
    return render_template('http-assets.html')

@app.route('/api/fresh-http-assets')
def legacy_fresh_http():
    return render_template('fresh-http-assets.html')


# =========================
# API Routes (JSON)
# =========================

@app.route('/api/programs')
def api_programs():
    """Get all programs."""
    programs = {}
    for p_name in get_all_programs():
        prog = load_program(p_name)
        programs[p_name] = {
            "scopes": prog.get("scope", []),
            "ooscope": prog.get("ooscope", []),
        }
    return jsonify(programs)


@app.route('/api/program/<program_name>')
def api_program(program_name):
    """Get single program details."""
    prog = load_program(program_name)
    if not prog:
        return jsonify({"error": "Program not found"}), 404

    return jsonify({
        "program_name": program_name,
        "scopes": prog.get("scope", []),
        "ooscope": prog.get("ooscope", []),
        "subdomains_count": len(load_all_subdomains(program_name)),
        "lives_count": len(load_lives(program_name)),
        "http_count": len(load_lives_http(program_name)),
        "nuclei_count": len(load_nuclei(program_name)),
        "sources": get_source_stats(program_name),
    })


@app.route('/api/subdomains/<program_name>')
def api_subdomains(program_name):
    """Get all subdomains for a program."""
    all_subs = load_all_subdomains(program_name)

    result = []
    for sub, info in all_subs.items():
        result.append({
            "subdomain": sub,
            "first_seen": info.get("first_seen"),
            "last_seen": info.get("last_seen"),
            "sources": list(info.get("sources", {}).keys()),
        })

    return jsonify({
        "program": program_name,
        "count": len(result),
        "subdomains": sorted(result, key=lambda x: x["subdomain"])
    })


@app.route('/api/subdomains/<program_name>/fresh')
def api_subdomains_fresh(program_name):
    """Get subdomains discovered in last 24 hours."""
    all_subs = load_all_subdomains(program_name)

    fresh = []
    for sub, info in all_subs.items():
        if is_fresh(info.get("first_seen", "")):
            fresh.append({
                "subdomain": sub,
                "first_seen": info.get("first_seen"),
                "sources": list(info.get("sources", {}).keys()),
            })

    return jsonify({
        "program": program_name,
        "count": len(fresh),
        "fresh_subdomains": sorted(fresh, key=lambda x: x["subdomain"])
    })


@app.route('/api/lives/<program_name>')
def api_lives(program_name):
    """Get live hosts for a program."""
    lives = load_lives(program_name)

    result = []
    for host, info in lives.items():
        result.append({
            "host": host,
            "domain": info.get("domain", ""),
            "ips": info.get("ips", []),
            "last_seen": info.get("last_seen", ""),
        })

    return jsonify({
        "program": program_name,
        "count": len(result),
        "lives": sorted(result, key=lambda x: x["host"])
    })


@app.route('/api/lives/<program_name>/fresh')
def api_lives_fresh(program_name):
    """Get live hosts seen in last 24 hours."""
    lives = load_lives(program_name)

    fresh = []
    for host, info in lives.items():
        if is_fresh(info.get("last_seen", "")):
            fresh.append({
                "host": host,
                "domain": info.get("domain", ""),
                "ips": info.get("ips", []),
                "last_seen": info.get("last_seen", ""),
            })

    return jsonify({
        "program": program_name,
        "count": len(fresh),
        "lives": sorted(fresh, key=lambda x: x["host"])
    })


@app.route('/api/http/<program_name>')
def api_http(program_name):
    """Get HTTP services for a program."""
    http_data = load_lives_http(program_name)

    result = []
    for host, info in http_data.items():
        result.append({
            "host": host,
            "url": info.get("url", ""),
            "status_code": info.get("status_code", ""),
            "title": info.get("title", ""),
            "tech": info.get("tech", []),
            "ips": info.get("ips", []),
            "webserver": info.get("webserver", ""),
            "last_seen": info.get("last_seen", ""),
        })

    return jsonify({
        "program": program_name,
        "count": len(result),
        "http_services": sorted(result, key=lambda x: x["host"])
    })


@app.route('/api/http/<program_name>/fresh')
def api_http_fresh(program_name):
    """Get HTTP services seen in last 24 hours."""
    http_data = load_lives_http(program_name)

    fresh = []
    for host, info in http_data.items():
        if is_fresh(info.get("last_seen", "")):
            fresh.append({
                "host": host,
                "url": info.get("url", ""),
                "status_code": info.get("status_code", ""),
                "title": info.get("title", ""),
                "last_seen": info.get("last_seen", ""),
            })

    return jsonify({
        "program": program_name,
        "count": len(fresh),
        "http_services": sorted(fresh, key=lambda x: x["host"])
    })


@app.route('/api/nuclei/<program_name>')
def api_nuclei(program_name):
    """Get nuclei findings for a program."""
    nuclei_data = load_nuclei(program_name)

    result = []
    for key, info in nuclei_data.items():
        result.append({
            "template": info.get("template", ""),
            "name": info.get("name", ""),
            "severity": info.get("severity", ""),
            "host": info.get("host", ""),
            "matched_at": info.get("matched_at", ""),
            "tags": info.get("tags", []),
            "description": info.get("description", ""),
            "first_seen": info.get("first_seen", ""),
            "last_seen": info.get("last_seen", ""),
        })

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    result.sort(key=lambda x: severity_order.get(x["severity"].lower(), 5))

    return jsonify({
        "program": program_name,
        "count": len(result),
        "findings": result
    })


@app.route('/api/nuclei')
def api_nuclei_all():
    """Get nuclei findings from ALL programs."""
    programs_list = get_all_programs()
    
    all_findings = []
    for p_name in programs_list:
        nuclei_data = load_nuclei(p_name)
        for key, info in nuclei_data.items():
            all_findings.append({
                "template": info.get("template", ""),
                "name": info.get("name", ""),
                "severity": info.get("severity", ""),
                "host": info.get("host", ""),
                "matched_at": info.get("matched_at", ""),
                "tags": info.get("tags", []),
                "description": info.get("description", ""),
                "first_seen": info.get("first_seen", ""),
                "last_seen": info.get("last_seen", ""),
                "program": p_name,
            })
    
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    all_findings.sort(key=lambda x: severity_order.get(x["severity"].lower(), 5))
    
    return jsonify({
        "count": len(all_findings),
        "findings": all_findings
    })

@app.route('/advanced-search')
def advanced_search_page():
    """Advanced search page."""
    return render_template('advanced-search.html')

@app.route('/api/stats')
def api_stats():
    """Get overall statistics."""
    programs_list = get_all_programs()

    stats = {
        "programs": len(programs_list),
        "total_subdomains": 0,
        "total_lives": 0,
        "total_http": 0,
        "total_nuclei": 0,
        "programs_detail": {}
    }

    for p_name in programs_list:
        all_subs = load_all_subdomains(p_name)
        lives = load_lives(p_name)
        lives_http = load_lives_http(p_name)
        nuclei = load_nuclei(p_name)

        stats["total_subdomains"] += len(all_subs)
        stats["total_lives"] += len(lives)
        stats["total_http"] += len(lives_http)
        stats["total_nuclei"] += len(nuclei)

        stats["programs_detail"][p_name] = {
            "subdomains": len(all_subs),
            "lives": len(lives),
            "http": len(lives_http),
            "nuclei": len(nuclei),
            "sources": get_source_stats(p_name),
        }

    return jsonify(stats)


# =========================
# Main
# =========================

if __name__ == '__main__':
    print("🏰 WatchTower Web UI starting...")
    print(f"   UI Files:  {UI_DIR}")
    print(f"   Database:  {DATABASE_DIR}")
    print(f"   URL:       http://0.0.0.0:5000")
    print()

    # Set template folder to ui/
    app.template_folder = str(UI_DIR)

    app.run(host='0.0.0.0', port=5000, debug=True)