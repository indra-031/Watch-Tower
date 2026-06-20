#!/usr/bin/env python3
"""
WatchTower - Program Sync
Reads JSON files from a directory and saves each as a program
in the file-based database (database/<program-name>/program.json).
"""

from pathlib import Path
import json
import argparse
import sys


# =========================
# Paths
# =========================

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"


# =========================
# Helpers
# =========================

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


def ensure_database_dir():
    """
    Create database directory if not exists.
    """
    DATABASE_DIR.mkdir(parents=True, exist_ok=True)


def save_program(program_name: str, data: dict):
    """
    Save program data into:
    database/<program-name>/program.json
    """
    safe_name = sanitize_name(program_name)

    program_dir = DATABASE_DIR / safe_name
    program_dir.mkdir(parents=True, exist_ok=True)

    output_file = program_dir / "program.json"

    with output_file.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)

    print(f"💾 Saved -> {output_file}")


# =========================
# Core
# =========================

def process_file(path: Path):
    """
    Process single JSON file.
    """
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)

    except json.JSONDecodeError as e:
        print(f"❌ JSON decode error in {path}: {e}")
        return

    except Exception as e:
        print(f"❌ Error reading {path}: {e}")
        return

    if not isinstance(data, dict):
        print(f"⚠️ Skipping non-dict JSON: {path}")
        return

    if not data:
        print(f"⚠️ Empty JSON file: {path}")
        return

    program_name = data.get("program_name")

    if not program_name:
        print(f"⚠️ Missing program_name in: {path}")
        return

    output_data = {
        "program_name": program_name,
        "scope": data.get("scope", data.get("scopes", [])),
        "ooscope": data.get("ooscope", data.get("ooscopes", []))
    }

    save_program(program_name, output_data)


def scan_directory(directory: Path):
    """
    Scan recursively for JSON files.
    """
    if not directory.exists():
        print(f"❌ Directory not found: {directory}")
        return

    files = sorted(directory.rglob("*.json"))

    if not files:
        print(f"⚠️ No JSON files found in: {directory}")
        return

    print(f"🔍 Found {len(files)} JSON files")

    for file_path in files:
        process_file(file_path)


# =========================
# Main
# =========================

def main():
    parser = argparse.ArgumentParser(
        description="WatchTower Program Sync - File-based, no database"
    )

    parser.add_argument(
        "directory",
        nargs="?",
        default=".",
        help="Directory containing JSON files (default: current directory)"
    )

    args = parser.parse_args()

    ensure_database_dir()

    scan_directory(Path(args.directory).resolve())


if __name__ == "__main__":
    main()