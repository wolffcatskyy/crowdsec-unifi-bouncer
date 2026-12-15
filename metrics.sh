#!/bin/bash
# CrowdSec UniFi Bouncer - Prometheus Metrics Collector
# Outputs metrics in Prometheus text format
#
# Usage:
#   ./metrics.sh              # Output metrics to stdout
#   ./metrics.sh --serve      # Start HTTP server on METRICS_PORT (default 9101)
#
# Environment variables:
#   METRICS_PORT      - HTTP server port (default: 9101)
#   BOUNCER_DIR       - Bouncer installation directory (default: /data/crowdsec-bouncer)
#   IPSET_NAME        - Name of the ipset (default: crowdsec-blacklists)
#   STATE_FILE        - Persistent state file for counters (default: $BOUNCER_DIR/metrics-state)

set -euo pipefail

# --- PATH hardening -----------------------------------------------------------
# cron/systemd provide a minimal PATH without /usr/sbin, where ipset/iptables
# live on UniFi OS. Without this, those calls silently fail under unattended
# execution while working fine in an interactive shell. See issue #53.
export PATH="/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

# Configuration
METRICS_PORT="${METRICS_PORT:-9101}"
BOUNCER_DIR="${BOUNCER_DIR:-/data/crowdsec-bouncer}"
IPSET_NAME="${IPSET_NAME:-crowdsec-blacklists}"
IPSET_V6_NAME="${IPSET_V6_NAME:-crowdsec6-blacklists}"
STATE_FILE="${STATE_FILE:-$BOUNCER_DIR/metrics-state}"
MEMORY_LOG="$BOUNCER_DIR/log/memory.log"

# Initialize state file if it doesn't exist
init_state() {
    if [ ! -f "$STATE_FILE" ]; then
        cat > "$STATE_FILE" << 'STATEOF'
errors_total=0
guardrail_triggered_total=0
guardrail_recovered_total=0
rules_restored_total=0
decisions_dropped_total=0
capacity_events_total=0
last_capacity_event=0
degraded=0
placement_warnings=0
placement_last_check=0
STATEOF
    fi
    # Ensure new fields exist in old state files (upgrade path)
    if ! grep -q "^decisions_dropped_total=" "$STATE_FILE" 2>/dev/null; then
        echo "decisions_dropped_total=0" >> "$STATE_FILE"
    fi
    if ! grep -q "^guardrail_recovered_total=" "$STATE_FILE" 2>/dev/null; then
        echo "guardrail_recovered_total=0" >> "$STATE_FILE"
    fi
    if ! grep -q "^capacity_events_total=" "$STATE_FILE" 2>/dev/null; then
        echo "capacity_events_total=0" >> "$STATE_FILE"
    fi
    if ! grep -q "^last_capacity_event=" "$STATE_FILE" 2>/dev/null; then
        echo "last_capacity_event=0" >> "$STATE_FILE"
    fi
    if ! grep -q "^degraded=" "$STATE_FILE" 2>/dev/null; then
        echo "degraded=0" >> "$STATE_FILE"
    fi
    if ! grep -q "^placement_warnings=" "$STATE_FILE" 2>/dev/null; then
        echo "placement_warnings=0" >> "$STATE_FILE"
    fi
    if ! grep -q "^placement_last_check=" "$STATE_FILE" 2>/dev/null; then
        echo "placement_last_check=0" >> "$STATE_FILE"
    fi
}

# Read counter from state file
read_counter() {
    local name="$1"
    grep "^${name}=" "$STATE_FILE" 2>/dev/null | cut -d= -f2 || echo "0"
}

# Increment counter in state file
increment_counter() {
    local name="$1"
    local current
    current=$(read_counter "$name")
    local new=$((current + 1))
    if grep -q "^${name}=" "$STATE_FILE" 2>/dev/null; then
        sed -i "s/^${name}=.*/${name}=${new}/" "$STATE_FILE"
    else
        echo "${name}=${new}" >> "$STATE_FILE"
    fi
    echo "$new"
}

# Set counter to specific value in state file
set_counter() {
    local name="$1"
    local value="$2"
    if grep -q "^${name}=" "$STATE_FILE" 2>/dev/null; then
        sed -i "s/^${name}=.*/${name}=${value}/" "$STATE_FILE"
    else
        echo "${name}=${value}" >> "$STATE_FILE"
    fi
}

# Add to counter (for batch increments)
add_counter() {
    local name="$1"
    local amount="$2"
    local current
    current=$(read_counter "$name")
    local new=$((current + amount))
    if grep -q "^${name}=" "$STATE_FILE" 2>/dev/null; then
        sed -i "s/^${name}=.*/${name}=${new}/" "$STATE_FILE"
    else
        echo "${name}=${new}" >> "$STATE_FILE"
    fi
    echo "$new"
}

# Collect and output metrics in Prometheus format
collect_metrics() {
    local timestamp
    timestamp=$(date +%s)

    # --- Bouncer Status ---
    local bouncer_up=0
    if systemctl is-active --quiet crowdsec-firewall-bouncer 2>/dev/null; then
        bouncer_up=1
    fi

    # --- ipset Metrics ---
    local ipset_entries=0
    local ipset_maxelem=0

    if ipset list "$IPSET_NAME" -t 2>/dev/null | grep "^Name:" >/dev/null; then
        ipset_entries=$(ipset list "$IPSET_NAME" -t 2>/dev/null | awk '/^Number of entries:/{print $NF}')
        ipset_maxelem=$(ipset list "$IPSET_NAME" -t 2>/dev/null | awk '/^Maxelem:/{print $NF} /^Header:/{for(i=1;i<=NF;i++) if($i=="maxelem") print $(i+1)}')
    fi
    ipset_entries="${ipset_entries:-0}"
    ipset_maxelem="${ipset_maxelem:-0}"

    # --- Memory Metrics ---
    local mem_available_kb=0
    mem_available_kb=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo 2>/dev/null || echo "0")

    local mem_total_kb=0
    mem_total_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo "0")

    # --- iptables Rules ---
    local input_rule_present=0
    local forward_rule_present=0

    if iptables -C INPUT -m set --match-set "$IPSET_NAME" src -j DROP 2>/dev/null; then
        input_rule_present=1
    fi
    if iptables -C FORWARD -m set --match-set "$IPSET_NAME" src -j DROP 2>/dev/null; then
        forward_rule_present=1
    fi

    # --- IPv6 ipset + rules (only meaningful when the v6 set exists) ---
    local ipset6_entries=0
    local ipset6_maxelem=0
    local input6_rule_present=0
    local forward6_rule_present=0

    if ipset list "$IPSET_V6_NAME" -t 2>/dev/null | grep "^Name:" >/dev/null; then
        ipset6_entries=$(ipset list "$IPSET_V6_NAME" -t 2>/dev/null | awk '/^Number of entries:/{print $NF}')
        ipset6_maxelem=$(ipset list "$IPSET_V6_NAME" -t 2>/dev/null | awk '/^Maxelem:/{print $NF} /^Header:/{for(i=1;i<=NF;i++) if($i=="maxelem") print $(i+1)}')
        if command -v ip6tables >/dev/null 2>&1; then
            if ip6tables -C INPUT -m set --match-set "$IPSET_V6_NAME" src -j DROP 2>/dev/null; then
                input6_rule_present=1
            fi
            if ip6tables -C FORWARD -m set --match-set "$IPSET_V6_NAME" src -j DROP 2>/dev/null; then
                forward6_rule_present=1
            fi
        fi
    fi
    ipset6_entries="${ipset6_entries:-0}"
    ipset6_maxelem="${ipset6_maxelem:-0}"

    # --- Last Sync from memory.log ---
    local last_sync_timestamp=0

    if [ -f "$MEMORY_LOG" ]; then
        local last_line
        last_line=$(tail -1 "$MEMORY_LOG" 2>/dev/null || echo "")
        if [ -n "$last_line" ]; then
            # Parse timestamp from format: "2026-02-04 05:00 entries=..."
            local date_str
            date_str=$(echo "$last_line" | awk '{print $1" "$2}')
            if [ -n "$date_str" ]; then
                last_sync_timestamp=$(date -d "$date_str" +%s 2>/dev/null || echo "0")
            fi
        fi
    fi

    # --- Counters from state file ---
    init_state
    local errors_total
    local guardrail_triggered_total
    local guardrail_recovered_total
    local rules_restored_total
    local decisions_dropped_total
    local capacity_events_total
    local last_capacity_event
    local degraded
    errors_total=$(read_counter "errors_total")
    guardrail_triggered_total=$(read_counter "guardrail_triggered_total")
    guardrail_recovered_total=$(read_counter "guardrail_recovered_total")
    rules_restored_total=$(read_counter "rules_restored_total")
    decisions_dropped_total=$(read_counter "decisions_dropped_total")
    capacity_events_total=$(read_counter "capacity_events_total")
    last_capacity_event=$(read_counter "last_capacity_event")
    degraded=$(read_counter "degraded")
    local placement_warnings
    local placement_last_check
    placement_warnings=$(read_counter "placement_warnings")
    placement_last_check=$(read_counter "placement_last_check")
    local placement_ok=1
    if [ "${placement_warnings:-0}" -gt 0 ]; then
        placement_ok=0
    fi

    # --- Capacity metrics ---
    local capacity_percent=0
    if [ "$ipset_maxelem" -gt 0 ]; then
        capacity_percent=$(awk "BEGIN {printf \"%.2f\", ($ipset_entries / $ipset_maxelem) * 100}")
    fi

    # Auto-set degraded if at capacity (>= 95%)
    if [ "$ipset_maxelem" -gt 0 ] && [ "$ipset_entries" -ge "$((ipset_maxelem * 95 / 100))" ]; then
        if [ "$degraded" != "1" ]; then
            set_counter "degraded" 1
            degraded=1
        fi
    fi

    # --- Output Prometheus Format ---
    cat << METRICSEOF
# HELP crowdsec_unifi_bouncer_up Whether the CrowdSec bouncer service is running (1=up, 0=down)
# TYPE crowdsec_unifi_bouncer_up gauge
crowdsec_unifi_bouncer_up $bouncer_up

# HELP crowdsec_unifi_bouncer_blocked_ips_total Current number of IPs in the crowdsec ipset
# TYPE crowdsec_unifi_bouncer_blocked_ips_total gauge
crowdsec_unifi_bouncer_blocked_ips_total $ipset_entries

# HELP crowdsec_unifi_bouncer_ipset_size Configured maximum size of the ipset (maxelem)
# TYPE crowdsec_unifi_bouncer_ipset_size gauge
crowdsec_unifi_bouncer_ipset_size $ipset_maxelem

# HELP crowdsec_unifi_bouncer_ipset_fill_ratio Ratio of current entries to max capacity (0.0-1.0)
# TYPE crowdsec_unifi_bouncer_ipset_fill_ratio gauge
crowdsec_unifi_bouncer_ipset_fill_ratio $(awk "BEGIN {if ($ipset_maxelem > 0) printf \"%.4f\", $ipset_entries/$ipset_maxelem; else print 0}")

# HELP crowdsec_unifi_bouncer_memory_available_kb Available system memory in kilobytes
# TYPE crowdsec_unifi_bouncer_memory_available_kb gauge
crowdsec_unifi_bouncer_memory_available_kb $mem_available_kb

# HELP crowdsec_unifi_bouncer_memory_total_kb Total system memory in kilobytes
# TYPE crowdsec_unifi_bouncer_memory_total_kb gauge
crowdsec_unifi_bouncer_memory_total_kb $mem_total_kb

# HELP crowdsec_unifi_bouncer_last_sync_timestamp Unix timestamp of the last ensure-rules.sh execution
# TYPE crowdsec_unifi_bouncer_last_sync_timestamp gauge
crowdsec_unifi_bouncer_last_sync_timestamp $last_sync_timestamp

# HELP crowdsec_unifi_bouncer_input_rule_present Whether the INPUT chain DROP rule is present (1=yes, 0=no)
# TYPE crowdsec_unifi_bouncer_input_rule_present gauge
crowdsec_unifi_bouncer_input_rule_present $input_rule_present

# HELP crowdsec_unifi_bouncer_forward_rule_present Whether the FORWARD chain DROP rule is present (1=yes, 0=no)
# TYPE crowdsec_unifi_bouncer_forward_rule_present gauge
crowdsec_unifi_bouncer_forward_rule_present $forward_rule_present

# HELP crowdsec_unifi_bouncer_errors_total Total number of errors encountered
# TYPE crowdsec_unifi_bouncer_errors_total counter
crowdsec_unifi_bouncer_errors_total $errors_total

# HELP crowdsec_unifi_bouncer_guardrail_triggered_total Number of times memory guardrail stopped the bouncer
# TYPE crowdsec_unifi_bouncer_guardrail_triggered_total counter
crowdsec_unifi_bouncer_guardrail_triggered_total $guardrail_triggered_total
# HELP crowdsec_unifi_bouncer_guardrail_recovered_total Number of times the bouncer was auto-restarted after memory recovered
# TYPE crowdsec_unifi_bouncer_guardrail_recovered_total counter
crowdsec_unifi_bouncer_guardrail_recovered_total $guardrail_recovered_total

# HELP crowdsec_unifi_bouncer_rules_restored_total Number of times iptables rules were re-added after removal
# TYPE crowdsec_unifi_bouncer_rules_restored_total counter
crowdsec_unifi_bouncer_rules_restored_total $rules_restored_total

# HELP crowdsec_unifi_bouncer_decisions_dropped_total Total decisions dropped due to ipset capacity (set is full)
# TYPE crowdsec_unifi_bouncer_decisions_dropped_total counter
crowdsec_unifi_bouncer_decisions_dropped_total $decisions_dropped_total

# HELP crowdsec_unifi_bouncer_capacity_events_total Number of ipset capacity events (times set was full)
# TYPE crowdsec_unifi_bouncer_capacity_events_total counter
crowdsec_unifi_bouncer_capacity_events_total $capacity_events_total

# HELP crowdsec_unifi_bouncer_last_capacity_event_timestamp Unix timestamp of last ipset capacity error (0 if never)
# TYPE crowdsec_unifi_bouncer_last_capacity_event_timestamp gauge
crowdsec_unifi_bouncer_last_capacity_event_timestamp $last_capacity_event

# HELP crowdsec_unifi_bouncer_capacity_percent Current ipset usage as a percentage (0-100)
# TYPE crowdsec_unifi_bouncer_capacity_percent gauge
crowdsec_unifi_bouncer_capacity_percent $capacity_percent

# HELP crowdsec_unifi_bouncer_degraded Whether the bouncer is at capacity and dropping decisions (1=degraded, 0=normal)
# TYPE crowdsec_unifi_bouncer_degraded gauge
crowdsec_unifi_bouncer_degraded $degraded

# HELP crowdsec_unifi_bouncer_blocked_ips6_total Current number of IPs in the IPv6 ipset (0 when IPv6 is disabled)
# TYPE crowdsec_unifi_bouncer_blocked_ips6_total gauge
crowdsec_unifi_bouncer_blocked_ips6_total $ipset6_entries

# HELP crowdsec_unifi_bouncer_ipset6_size Configured maximum size of the IPv6 ipset (maxelem)
# TYPE crowdsec_unifi_bouncer_ipset6_size gauge
crowdsec_unifi_bouncer_ipset6_size $ipset6_maxelem

# HELP crowdsec_unifi_bouncer_ipset6_fill_ratio Ratio of current IPv6 entries to max capacity (0.0-1.0)
# TYPE crowdsec_unifi_bouncer_ipset6_fill_ratio gauge
crowdsec_unifi_bouncer_ipset6_fill_ratio $(awk "BEGIN {if ($ipset6_maxelem > 0) printf \"%.4f\", $ipset6_entries/$ipset6_maxelem; else print 0}")

# HELP crowdsec_unifi_bouncer_input6_rule_present Whether the IPv6 INPUT chain DROP rule is present (1=yes, 0=no)
# TYPE crowdsec_unifi_bouncer_input6_rule_present gauge
crowdsec_unifi_bouncer_input6_rule_present $input6_rule_present

# HELP crowdsec_unifi_bouncer_forward6_rule_present Whether the IPv6 FORWARD chain DROP rule is present (1=yes, 0=no)
# TYPE crowdsec_unifi_bouncer_forward6_rule_present gauge
crowdsec_unifi_bouncer_forward6_rule_present $forward6_rule_present

# HELP crowdsec_unifi_bouncer_rule_placement_ok Whether the DROP rules sit at the top of INPUT/FORWARD, ahead of UniFi's chains (1=ok, 0=drift; checked every 5 min by ensure-rules.sh)
# TYPE crowdsec_unifi_bouncer_rule_placement_ok gauge
crowdsec_unifi_bouncer_rule_placement_ok $placement_ok

# HELP crowdsec_unifi_bouncer_rule_placement_warnings Number of placement warnings from the last check (0 = rules sit above UniFi chains)
# TYPE crowdsec_unifi_bouncer_rule_placement_warnings gauge
crowdsec_unifi_bouncer_rule_placement_warnings $placement_warnings

# HELP crowdsec_unifi_bouncer_rule_placement_last_check_timestamp Unix timestamp of the last placement check (0 if never)
# TYPE crowdsec_unifi_bouncer_rule_placement_last_check_timestamp gauge
crowdsec_unifi_bouncer_rule_placement_last_check_timestamp $placement_last_check

# HELP crowdsec_unifi_bouncer_scrape_timestamp Unix timestamp when these metrics were collected
# TYPE crowdsec_unifi_bouncer_scrape_timestamp gauge
crowdsec_unifi_bouncer_scrape_timestamp $timestamp
METRICSEOF
}

# Simple HTTP server using netcat
serve_metrics() {
    echo "Starting CrowdSec UniFi Bouncer metrics server on port $METRICS_PORT..."

    # Check for netcat variants
    local nc_cmd=""
    if command -v nc >/dev/null 2>&1; then
        nc_cmd="nc"
    elif command -v netcat >/dev/null 2>&1; then
        nc_cmd="netcat"
    else
        echo "Error: netcat (nc) not found" >&2
        exit 1
    fi

    while true; do
        # Collect metrics
        local metrics
        metrics=$(collect_metrics)

        # Build HTTP response
        local response
        response=$(cat << HTTPEOF
HTTP/1.1 200 OK
Content-Type: text/plain; version=0.0.4; charset=utf-8
Content-Length: ${#metrics}
Connection: close

$metrics
HTTPEOF
)

        # Serve single request (netcat behavior varies by version)
        echo -e "$response" | $nc_cmd -l -p "$METRICS_PORT" -q 1 2>/dev/null || \
        echo -e "$response" | $nc_cmd -l "$METRICS_PORT" 2>/dev/null || \
        echo -e "$response" | $nc_cmd -l -p "$METRICS_PORT" 2>/dev/null || true
    done
}

# Helper functions for ensure-rules.sh to call
record_error() {
    init_state
    increment_counter "errors_total" >/dev/null
}

record_guardrail() {
    init_state
    increment_counter "guardrail_triggered_total" >/dev/null
}

record_guardrail_recovery() {
    init_state
    increment_counter "guardrail_recovered_total" >/dev/null
}

record_rule_restored() {
    init_state
    increment_counter "rules_restored_total" >/dev/null
}

record_decisions_dropped() {
    local count="${1:-1}"
    init_state
    # Increment dropped count
    add_counter "decisions_dropped_total" "$count" >/dev/null
    # Increment event count
    increment_counter "capacity_events_total" >/dev/null
    # Update last event timestamp
    set_counter "last_capacity_event" "$(date +%s)"
    # Set degraded flag
    set_counter "degraded" 1
}

record_placement() {
    local warnings="${1:-0}"
    case "$warnings" in
        ''|*[!0-9]*) warnings=0 ;;
    esac
    init_state
    set_counter "placement_warnings" "$warnings"
    set_counter "placement_last_check" "$(date +%s)"
}

clear_degraded() {
    init_state
    set_counter "degraded" 0
}

# Main
case "${1:-}" in
    --serve)
        serve_metrics
        ;;
    --record-error)
        record_error
        ;;
    --record-guardrail)
        record_guardrail
        ;;
    --record-guardrail-recovery)
        record_guardrail_recovery
        ;;
    --record-rule-restored)
        record_rule_restored
        ;;
    --record-dropped|--record-decisions-dropped)
        # Usage: --record-dropped [count] or --record-decisions-dropped [count]
        record_decisions_dropped "${2:-1}"
        ;;
    --clear-degraded)
        clear_degraded
        ;;
    --record-placement)
        # Usage: --record-placement <warning-count> (called by ensure-rules.sh every 5 min)
        record_placement "${2:-0}"
        ;;
    --help|-h)
        cat << HELPEOF
CrowdSec UniFi Bouncer - Prometheus Metrics

Usage:
  $0              Output metrics to stdout (for debugging)
  $0 --serve      Start HTTP server on port \$METRICS_PORT (default: 9101)

Recording helpers (for use by ensure-rules.sh and ipset-capacity-monitor.sh):
  $0 --record-error              Increment errors_total counter
  $0 --record-guardrail          Increment guardrail_triggered_total counter
  $0 --record-guardrail-recovery Increment guardrail_recovered_total counter
  $0 --record-rule-restored      Increment rules_restored_total counter
  $0 --record-dropped [N]        Record N decisions dropped due to capacity (default: 1)
  $0 --record-decisions-dropped [N]  Alias for --record-dropped
  $0 --clear-degraded            Clear degraded status (after capacity freed)
  $0 --record-placement <N>      Record N placement warnings from the latest --placement check

Environment variables:
  METRICS_PORT    HTTP server port (default: 9101)
  BOUNCER_DIR     Installation directory (default: /data/crowdsec-bouncer)
  IPSET_NAME      ipset name (default: crowdsec-blacklists)
  STATE_FILE      Counter state file (default: \$BOUNCER_DIR/metrics-state)

Example Prometheus scrape config:
  - job_name: 'crowdsec-unifi-bouncer'
    static_configs:
      - targets: ['<unifi-device-ip>:9101']
    scrape_interval: 60s
HELPEOF
        ;;
    *)
        collect_metrics
        ;;
esac
