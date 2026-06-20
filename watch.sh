#!/bin/bash
# ======================================================
# WatchTower - Automated Pipeline Runner
# Runs all modules sequentially and logs output.
# ======================================================

# =========================
# Colors
# =========================
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
MAGENTA='\033[0;35m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
GRAY='\033[0;90m'
RESET='\033[0m'

# =========================
# Config
# =========================
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DATABASE_DIR="$SCRIPT_DIR/database"
PROGRAMS_DIR="$SCRIPT_DIR/programs"

# =========================
# Log Setup
# =========================
get_next_log_number() {
    local program="$1"
    local log_dir="$DATABASE_DIR/$program/log"
    local num=1
    mkdir -p "$log_dir"
    while [ -f "$log_dir/log${num}.txt" ]; do
        num=$((num + 1))
    done
    echo "$num"
}

setup_log() {
    local program="$1"
    local log_num=$(get_next_log_number "$program")
    local log_file="$DATABASE_DIR/$program/log/log${log_num}.txt"
    echo "$log_file"
}

# =========================
# Banner
# =========================
banner() {
    echo -e "${MAGENTA}"
    echo "╔══════════════════════════════════════════════════════╗"
    echo "║                🏰 WATCHTOWER RUNNER                  ║"
    echo "╚══════════════════════════════════════════════════════╝"
    echo -e "${RESET}"
}

# =========================
# Run Module
# =========================
run_module() {
    local step="$1"
    local name="$2"
    local log_file="$3"
    shift 3

    echo -e "${BLUE}┌──────────────────────────────────────────────────────┐${RESET}"
    echo -e "${BLUE}│${RESET} ${WHITE}Step ${step}: ${name}${RESET}"
    echo -e "${BLUE}│${RESET} ${GRAY}Command: $@${RESET}"
    echo -e "${BLUE}└──────────────────────────────────────────────────────┘${RESET}"
    echo ""

    {
        echo "======================================================"
        echo "Step ${step}: ${name}"
        echo "Command: $@"
        echo "Started: $(date '+%Y-%m-%d %H:%M:%S')"
        echo "======================================================"
        echo ""
    } >> "$log_file"

    "$@" 2>&1 | tee -a "$log_file"
    local exit_code=${PIPESTATUS[0]}

    echo ""

    if [ $exit_code -eq 0 ]; then
        echo -e "${GREEN}✅ Step ${step} completed successfully${RESET}"
        {
            echo ""
            echo "Step ${step} completed: $(date '+%Y-%m-%d %H:%M:%S')"
            echo "Status: SUCCESS"
            echo ""
        } >> "$log_file"
    else
        echo -e "${YELLOW}⚠️  Step ${step} finished with exit code ${exit_code}${RESET}"
        {
            echo ""
            echo "Step ${step} completed: $(date '+%Y-%m-%d %H:%M:%S')"
            echo "Status: exit code ${exit_code}"
            echo ""
        } >> "$log_file"
    fi

    echo ""
}

# =========================
# Get Program Name
# =========================
get_program_name() {
    if [ -d "$DATABASE_DIR" ]; then
        for dir in "$DATABASE_DIR"/*/; do
            [ -d "$dir" ] || continue
            local name=$(basename "$dir")
            if [ "$name" != "log" ] && [ -f "$dir/program.json" ]; then
                echo "$name"
                return
            fi
        done
    fi
    echo "default"
}

# =========================
# Send Pipeline Notification
# =========================
notify_pipeline() {
    local type="$1"  # start or complete
    local program="$2"
    
    python3 -c "
import sys
sys.path.insert(0, '$SCRIPT_DIR')
from notification.telegram import pipeline_start, pipeline_complete
if '$type' == 'start':
    pipeline_start('$program', 'Full Pipeline')
else:
    pipeline_complete('$program')
" 2>/dev/null
}

# =========================
# Main
# =========================
main() {
    banner

    START_TIME=$(date '+%Y-%m-%d %H:%M:%S')

    echo -e "${CYAN}Started: ${START_TIME}${RESET}"
    echo ""

    # =============================================
    # Step 1: Sync Programs
    # =============================================
    TEMP_LOG="/tmp/watchtower_sync_$$.log"

    run_module 1 "Sync Programs" "$TEMP_LOG" \
        python3 "$SCRIPT_DIR/programs/watch_sync_programs.py" "$PROGRAMS_DIR"

    PROGRAM_NAME=$(get_program_name)
    LOG_FILE=$(setup_log "$PROGRAM_NAME")

    if [ -f "$TEMP_LOG" ]; then
        cat "$TEMP_LOG" >> "$LOG_FILE"
        rm -f "$TEMP_LOG"
    fi

    echo -e "${CYAN}Program: ${PROGRAM_NAME}${RESET}"
    echo -e "${GRAY}📝 Log:     ${LOG_FILE}${RESET}"
    echo ""

    {
        echo "Program: $PROGRAM_NAME"
        echo "Log:     log$(basename "$LOG_FILE" .txt | sed 's/log//').txt"
        echo ""
    } >> "$LOG_FILE"

    # 🔔 Pipeline start
    notify_pipeline "start" "$PROGRAM_NAME"

    # =============================================
    # Step 2: Enum All
    # =============================================
    run_module 2 "Enum Subdomains" "$LOG_FILE" \
        python3 "$SCRIPT_DIR/enum/watch_enum_all.py"

    # =============================================
    # Step 3: DNS All
    # =============================================
    run_module 3 "DNS Resolution" "$LOG_FILE" \
        python3 "$SCRIPT_DIR/ns/watch_ns_all.py"

    # =============================================
    # Step 4: HTTP All
    # =============================================
    run_module 4 "HTTP Probing" "$LOG_FILE" \
        python3 "$SCRIPT_DIR/http/watch_http_all.py"

    # =============================================
    # Step 4b: Port Scan (Fresh)
    # =============================================
    run_module 5 "Port Scan (Fresh)" "$LOG_FILE" \
        python3 "$SCRIPT_DIR/http/watch_portscan.py" --all --fresh

    # =============================================
    # Step 4c: Screenshots (Fresh)
    # =============================================
    run_module 6 "Screenshots (Fresh)" "$LOG_FILE" \
        python3 "$SCRIPT_DIR/http/watch_screenshot.py" --all --fresh

    # =============================================
    # Step 7: Nuclei Fresh
    # =============================================
    run_module 7 "Nuclei Fresh" "$LOG_FILE" \
        python3 "$SCRIPT_DIR/nuclei/watch_nuclei_fresh.py"

    # =============================================
    # Step 8: Diff & Notify
    # =============================================
    run_module 8 "Diff & Notify" "$LOG_FILE" \
        python3 "$SCRIPT_DIR/notification/telegram.py"

    END_TIME=$(date '+%Y-%m-%d %H:%M:%S')

    echo -e "${GREEN}╔══════════════════════════════════════════════════════╗${RESET}"
    echo -e "${GREEN}║              ✅ PIPELINE COMPLETED!                  ║${RESET}"
    echo -e "${GREEN}╚══════════════════════════════════════════════════════╝${RESET}"
    echo ""
    echo -e "${CYAN}Started: ${START_TIME}${RESET}"
    echo -e "${CYAN}Ended:   ${END_TIME}${RESET}"
    echo -e "${GRAY}Log:     ${LOG_FILE}${RESET}"
    echo ""

    {
        echo ""
        echo "╔══════════════════════════════════════════════════════╗"
        echo "║              ✅ PIPELINE COMPLETED!                  ║"
        echo "╚══════════════════════════════════════════════════════╝"
        echo ""
        echo "Started: $START_TIME"
        echo "Ended:   $END_TIME"
        echo ""
    } >> "$LOG_FILE"


}

main