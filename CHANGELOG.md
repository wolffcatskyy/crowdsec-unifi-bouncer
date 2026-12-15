# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Claims and verified state in the sidecar** - Every observed decision is a claim with provenance; a deletion releases only its own claim and never lifts enforcement another selected claim owns. Unknown-value deletions are held and recorded instead of deleting by value. Desired transitions carry pending age until ipset read-back verifies them. A reconcile gate holds empty or sharply shrunk full-sync snapshots with 503 instead of stripping enforcement, accepting a genuine shrink only after a consistent repeat snapshot. New `status`, `status ip`, and `why` CLI commands (all `--json`) separate decision, desired, delivered, and verified layers and report ipset divergence, with foreign members reported and never deleted. Patterns adapted from developingchet's cs-unifi-bouncer-pro; thank you, developingchet.
- **Review fixes on the claims/verified-state work** - The daemon now runs the ipset read-back loop itself (`read_back.interval`, default 60s, `0s` disables for remote sidecars; unreachable ipset degrades verified state to unknown). Filtered `/v1/decisions` queries no longer replace tracker state, poison reconcile-gate counts, or populate the unfiltered cache. A deletion for a never-observed claim on a known-but-unselected value is held like an unknown value instead of deleting by value. ShellCheck SC2337 pipeline warnings fixed in the capacity monitor and metrics scripts.
- **CI supply-chain pinning** - GitHub Actions pinned to commit SHAs, yamllint and staticcheck pinned, Dependabot added for actions, Go modules, and Docker. Shell ipset capacity parsers now read the ipset 7.x inline `Header:` maxelem form for both families.

### Added
- **TLS for the upstream LAPI (#75)** - The sidecar can now talk to an HTTPS LAPI with a custom CA and optional client certificate (mTLS) via `upstream_tls.*` in `config.yaml` or the `UPSTREAM_LAPI_CA_CERT`, `UPSTREAM_LAPI_CLIENT_CERT`, `UPSTREAM_LAPI_CLIENT_KEY` and `UPSTREAM_LAPI_TLS_INSECURE_SKIP_VERIFY` environment variables. Applies to every outgoing LAPI call, including pass-through requests. Unset means no change in behaviour. Not yet verified against real UniFi hardware.
- **Feed confidence scoring (8th scoring factor)** - The sidecar now ranks crowdsec-blocklist-import decisions by source-feed quality instead of treating all bulk imports the same. Feed and confidence are parsed from the scenario name (`external/blocklist-import/<feed>/c<0-100>`, written by blocklist-import with `SCENARIO_FORMAT=structured`). Legacy names (`external/blocklist (Feed Name)`) are recognized too and can get confidence from the new `scoring.feed_scoring.feeds` overrides. Penalty-only (default up to -30 pts), so imports never climb above CAPI, local or manual decisions; decisions with unknown confidence score exactly as before.
- `crowdsec_sidecar_feed_kept{feed}` and `crowdsec_sidecar_feed_dropped{feed}` metrics.
- **Live LAPI CI test** (`.github/workflows/live-lapi.yml`) - Runs crowdsec-blocklist-import with `SCENARIO_FORMAT=structured` against a real CrowdSec container, points the sidecar at that LAPI, and asserts scenarios round-trip byte-for-byte and that truncation drops the lowest-confidence import first while a manual ban survives. Also asserts the LAPI has no online API credentials or console enrollment, so imported alerts cannot leak upstream as community signals.

### Release plan
- Feed confidence scoring ships as opt-in in **v2.6** (importer v3.9, `SCENARIO_FORMAT=structured`).
- Structured becomes the importer default in **v4.0**, staged through its `PRESET` mechanism.
- No public claims about the combined feature until it has run on real UniFi hardware (the CI live-LAPI run covers the software side).
- `ipset-capacity-monitor.sh --placement` - read-only check that the crowdsec DROP rules sit above UniFi's firewall/zone chains in `INPUT` and `FORWARD`. Warns if a rule is missing, below a UniFi jump or an ACCEPT, or if native nftables tables appear. Also shown in `--status`.
- `docs/zone-placement.md` - where the bouncer's rules land relative to UniFi's legacy and zone-based firewall chains on UniFi OS 4 vs 5, sourced and tagged by confidence, plus what would change under nftables.

### Fixed
- **`ensure-rules.sh` only checked that the DROP rules exist, not that they are first.** If UniFi reprovisioning inserted its own jumps above the bouncer's rules without flushing, the DROPs would sit below the zone chains - where an allow policy can accept a banned source - and nothing would notice. `ensure-rules.sh` (and `setup.sh`) now move a displaced rule back to position 1 of `INPUT`/`FORWARD`, not just re-add missing ones.

### Added
- **Placement drift monitoring on the 5-minute cron.** `ensure-rules.sh` now runs the `--placement` check every cycle and records the warning count, so drift is caught even when nobody runs the check by hand. New metrics-endpoint gauges: `crowdsec_unifi_bouncer_rule_placement_ok` (1=ok, 0=drift), `crowdsec_unifi_bouncer_rule_placement_warnings`, and `crowdsec_unifi_bouncer_rule_placement_last_check_timestamp`.
- **IPv6 enforcement (beta, pending hardware verification).** With `disable_ipv6: false` (now the default in the config template) the bouncer fills a separate inet6 ipset (`crowdsec6-blacklists`, matching the upstream bouncer's `blacklists_ipv6`), and `setup.sh`/`ensure-rules.sh` mirror the DROP rules into `ip6tables` at position 1 of `INPUT`/`FORWARD`. `log-rules.sh` covers the v6 WAN chains, `--placement` checks the v6 chains when the v6 set exists, and the metrics endpoint gains `crowdsec_unifi_bouncer_blocked_ips6_total`, `crowdsec_unifi_bouncer_ipset6_size`, `crowdsec_unifi_bouncer_ipset6_fill_ratio`, and v6 rule-presence gauges. On v2.5.x and earlier the bouncer is IPv4 only: IPv6 decisions are not enforced.
- **Separate IPv6 capacity limits.** The inet6 set has its own maxelem (`MAXELEM_V6_OVERRIDE`, defaults to 2,000 entries), and the sidecar caps v6 decisions independently with `max_decisions_v6` (defaults to 1,000) - a v6 flood can't evict v4 decisions and vice versa. New sidecar metric `crowdsec_sidecar_max_decisions_v6`.

### Upgrade note for v2.6
- Existing bouncer configs are not rewritten by the installer. Upgrading from v2.5.x retains `disable_ipv6: true` and stays IPv4-only; `setup.sh` now warns. After the hardware test, opt in by setting `disable_ipv6: false` in `/data/crowdsec-bouncer/crowdsec-firewall-bouncer.yaml` and restarting the bouncer. New installs use the v2.6 template with IPv6 on.
- IPv6 uses a small separate default: 2,000 ipset entries (`MAXELEM_V6_OVERRIDE` can change it) and 1,000 sidecar decisions (`max_decisions_v6` can change it). This adds to the IPv4 set. The prior UDR 40K figure measured total memory, not 40K per set; combined v4+v6 capacity still needs the v2.6 hardware run.
### Changed
- **on-boot-script-2.x is installed for you if missing** - `install.sh` (and so `bootstrap.sh`) now checks for unifi-utilities' on-boot-script-2.x (`udm-boot`). If it's present, nothing changes. If it's missing, the installer downloads `udm-boot.service` from a pinned unifi-common commit, verifies its SHA-256, installs and enables it, then adds the `/data/on_boot.d/99-crowdsec-bouncer.sh` hook. A checksum mismatch or failed download aborts before anything on the device is changed. The pin lives in a marked config block at the top of `install.sh`; nothing is vendored. Opt out with `ONBOOT_AUTO_INSTALL=0`.
- Links updated: on-boot-script-2.x moved from unifios-utilities to [unifi-common](https://github.com/unifi-utilities/unifi-common).

## [2.5.4] - 2026-09-24

### Fixed
- **Bouncer stayed stopped after a UniFi OS firmware update** - Updates keep `/data/` but reset `/etc/` and root's crontab, removing the systemd unit link, the enable link, and the cron jobs. `setup.sh` only runs when the service starts and `ensure-rules.sh` only acts while the bouncer is running, so nothing brought it back and nothing warned. `install.sh` also never ran `systemctl enable`. Reported with a clear write-up by @RichBrew (discussion #46).

### Added
- `boot-restore.sh` - idempotent: re-links and enables the service, restores the cron jobs, and with `--boot` starts the bouncer.
- `install.sh` now enables the service and, when unifios-utilities on-boot-script-2.x is present (`/data/on_boot.d`), installs `/data/on_boot.d/99-crowdsec-bouncer.sh` so this runs on every boot. Without it, the installer warns and prints the manual command.

### Changed
- README and docs no longer claim "firmware-proof" persistence without on-boot-script; new Firmware updates section.

## [2.5.3] - 2026-09-24

### Fixed
- **Capacity monitor always reported 0% fill on ipset 7.x (UniFi OS)** - `ipset-capacity-monitor.sh` parsed maxelem only from a standalone `Maxelem:` line, which ipset 7.x never prints (capacity is inline in the `Header:` line). Result: `Entries: N / 0`, `Fill Ratio: 0%`, and the 90%/95% warnings never fired even near full. Now parses `maxelem` from the `Header:` line with a fallback to the legacy `Maxelem:` line. Reported and root-caused by @ahmaddxb with a tested fix. (Closes #63)

## [2.5.2] - 2026-09-22

### Fixed
- **Bootstrap version selection** — Stop forcing the obsolete upstream firewall-bouncer v0.0.34. The default one-line install now lets `install.sh` resolve the latest upstream release, while an explicit `BOUNCER_VERSION` still pins reproducibly.

## [2.5.1] - 2026-07-21

### Fixed
- **LOG rule persistence on UCG Fiber / UniFi OS 4.x** — `log-rules.sh` now re-applied via 5-min cron (fixes parser issue #7). Previously, LOG rules were only deployed once at install/boot and vanished after a bouncer restart or iptables flush, while DROP rules already self-healed via `ensure-rules.sh`.

### Added
- **iptables LOG rules** — `log-rules.sh` inserts LOG rules before every DROP rule in UniFi WAN firewall chains, giving CrowdSec visibility into blocked traffic
  - Enables detection of port scans and brute force from already-blocked IPs
  - Structured log prefixes (`[UNIFI-WAN_LOCAL-D-ALL]`, `[UNIFI-WAN_LAN-D-INVALID]`) parseable by crowdsec-unifi-parser
  - Rate-limited (10/min burst 20) to prevent log flooding
  - Idempotent — safe to run repeatedly; cleans up old rules before re-inserting
  - Automatically maintained by `ensure-rules.sh` (survives reboots and firmware updates)
  - Supports all WAN chains: LOCAL, LAN, IN, DMZ, GUEST, VPN, WAN
  - Standalone usage: `--status`, `--remove`, `--quiet` flags

## [2.5.0] - 2026-07-21

### Fixed
- **Stream tracker cap mode silently drops incrementals after full sync** — when a full sync returned more CAPI decisions than `maxDecisions` (e.g., UDM Pro with 20k active vs 15k max), the incremental counter started already over the cap, silently dropping all subsequent incremental decisions. The cap now only applies to INCREMENTAL CAPI additions after the full sync baseline; baseline decisions are tracked separately in `fullSyncSet` and always passed through authoritatively. (Closes #58)
- **Stream tracker evict mode causes mass eviction on restart** — after sidecar restart, `SetCapFromFullSync` repopulated the eviction-ordered `tracked` slice with all baseline CAPI decisions, making evictions potentially replace baseline (full-sync) decisions. The `tracked` slice now only holds incremental decisions; eviction can never touch the authoritative baseline. (Closes #57)

### Added
- `BaseCount` metric to expose the full-sync baseline CAPI decision count separately from incremental `CAPICount`
- 4 new regression tests for #57 and #58 behaviors

## [2.4.0] - 2026-03-13

### Added
- **AbuseIPDB reporting** — automatically report locally-banned IPs to [AbuseIPDB](https://www.abuseipdb.com/) via the sidecar proxy
  - Async fire-and-forget reporting — never blocks or affects decision processing
  - CrowdSec scenario-to-AbuseIPDB category mapping (SSH → 22/18, HTTP → 21, etc.)
  - Daily rate limiting (default: 100/day free tier, configurable for premium)
  - Smart origin filtering — only reports local CrowdSec and cscli bans; skips CAPI and blocklist-import decisions to prevent circular reporting
  - Prometheus metrics: `abuseipdb_reports_total`, `abuseipdb_reports_queued`
  - Configurable via environment variables (`ABUSEIPDB_API_KEY`, `ABUSEIPDB_REPORT_ENABLED`) or `config.yaml`
- 19 new tests for AbuseIPDB reporter, config, and handler integration

## [2.3.0] - 2026-03-08

### Added
- **Stream-aware decision capping** — prevents ipset overflow on high-churn CAPI streams
- `MAX_DECISIONS` and `EVICTION_MODE` environment variables for controlling CAPI decision limits
- StreamTracker for cumulative CAPI tracking across incremental updates
- Local decisions (origin: crowdsec, cscli) always pass through regardless of cap
- 7 new Prometheus metrics for stream tracking
- 32 tests for stream capping logic

## [2.2.0] - 2026-03-05

### Added
- **Effectiveness metrics** for the sidecar proxy — per-origin kept/dropped counters, score distribution, recidivism stats, false-negative detection
- Multi-arch Docker images published to GHCR (amd64/arm64)
- GitHub Actions workflow for automated Docker publishing

## [2.1.0]

### Added
- **Intelligent sidecar proxy** with 7-factor scoring system
- Decision prioritization: scores 120K+ decisions across scenario, origin, TTL, decision type, freshness, CIDR, and recidivism factors
- Configurable scoring weights and scenario patterns
- Prometheus metrics endpoint
- Health check endpoint
- Response caching to reduce LAPI load

## [2.0.0]

### Changed
- **Complete rewrite** — replaced Python/Docker bouncer (UniFi controller API) with the official Go binary using ipset/iptables directly
- No MongoDB thrashing, no UniFi credentials needed
- 15 MB RAM footprint (down from ~200 MB)
- 10s polling interval (down from 60s)

### Added
- Auto-detection of UniFi device model with safe ipset limit defaults
- Firmware-proof persistence (survives UniFi OS updates, reboots, controller reprovisioning)
- One-line bootstrap installer
- Cron-based iptables rule recovery
- ipset capacity monitoring with Prometheus metrics

[2.5.4]: https://github.com/wolffcatskyy/crowdsec-unifi-bouncer/compare/v2.5.3...v2.5.4
[2.5.0]: https://github.com/wolffcatskyy/crowdsec-unifi-bouncer/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/wolffcatskyy/crowdsec-unifi-bouncer/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/wolffcatskyy/crowdsec-unifi-bouncer/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/wolffcatskyy/crowdsec-unifi-bouncer/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/wolffcatskyy/crowdsec-unifi-bouncer/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/wolffcatskyy/crowdsec-unifi-bouncer/releases/tag/v2.0.0
