# Next-generation design strategy

This project is maintained on two tracks.

## Current release line

The existing bouncer remains the supported release. Bugs are fixed, security
and compatibility updates continue, and no one needs to change anything today.

## Next-generation design

In parallel, a clean-architecture design is being developed and reviewed in
the open before any code is committed. The current design accumulated
features on an event-stream filter: cap modes, scoring, reporting, and
metrics layered onto stream forwarding. That shape produced a recurring
class of reconciliation bugs between LAPI state, tracker state, and actual
firewall state. Each fix was correct locally; the structure kept generating
the next one.

### Design principles

- Self-healing: recover automatically from restarts, firmware updates, and
  interrupted connections.
- Predictable: always know what is supposed to be blocked and what is
  actually blocked.
- Lightweight: minimize processing and memory burden on the gateway.
- Effortless: installation, configuration, and maintenance should feel
  almost invisible.
- Boring by default: clever architecture, predictable behavior.

### Techniques under design

- One authoritative decision set as the single source of truth, replacing
  multiple state holders and counters that can drift.
- Selection as a pure derivation over that set: deterministic ranking,
  explainable tiers, cap compliance by construction.
- Stream demoted to a latency optimization; periodic reconciliation is the
  explicit drift budget. Startup, reconnect, and periodic resync run one
  identical path.
- Verification as a first-class component: read back actual ipset/nft state,
  compare against desired state, expose divergence and verification age.
  Predictability proven, not assumed.
- Core scope discipline: choose, install, verify, recover, status.
  Reporting and metrics consumers ship separately.
- Bounded memory by construction, measured per gateway class and published.

### Benefits if the design proves out

- Whole bug classes eliminated by construction: counter drift, stale
  capacity slots, replacement-cap accounting errors.
- Desired-versus-actual firewall state always visible in one health signal.
- Recovery from restart, firmware update, or interrupted connection through
  the normal path, not special cases.
- Leaner core with fewer configuration modes to understand or misconfigure.

### How the decision gets made

No rewrite is committed until measurements say so. Baselines first, then
probes for read-back cost and full-list completeness, shadow-mode comparison
against the current release, chaos and soak testing. If targeted cleanup
plus verification reaches the same bar at materially lower risk, cleanup
wins. Architecture and success metrics are reviewed adversarially before
implementation begins.

Feedback on the design principles and the user-visible behavior is welcome
in issues. Please do not run unreleased design branches in production.
