package proxy

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/tracker"
)

// StatusSchemaVersion versions the /sidecar/status JSON contract.
const StatusSchemaVersion = 1

type gateStatus struct {
	Stale         bool      `json:"stale"`
	StaleSince    time.Time `json:"stale_since,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	LastGoodRawV4 int       `json:"last_good_raw_v4"`
	LastGoodRawV6 int       `json:"last_good_raw_v6"`
	LastGoodAt    time.Time `json:"last_good_at,omitempty"`
	Source        string    `json:"snapshot_source,omitempty"`
}

type familyStatus struct {
	DesiredValues []string            `json:"desired_values"`
	Entries       []tracker.Entry     `json:"entries"`
	Tombstones    []tracker.Tombstone `json:"tombstones,omitempty"`
	Metrics       tracker.Metrics     `json:"metrics"`
	ReadBack      readBackStatus      `json:"read_back"`
}

type statusResponse struct {
	SchemaVersion        int          `json:"schema_version"`
	GeneratedAt          time.Time    `json:"generated_at"`
	HiddenClaimsPossible bool         `json:"hidden_claims_possible"`
	Gate                 gateStatus   `json:"gate"`
	IPv4                 familyStatus `json:"ipv4"`
	IPv6                 familyStatus `json:"ipv6"`
}

// authorizeStatus guards the status surface, which exposes the ban list and
// provenance. With a configured token, require it (constant-time compare).
// Without one, loopback callers only.
func (h *Handler) authorizeStatus(w http.ResponseWriter, r *http.Request) bool {
	if h.cfg.StatusToken != "" {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(h.cfg.StatusToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		http.Error(w, "status endpoint is loopback-only without SIDECAR_STATUS_TOKEN", http.StatusForbidden)
		return false
	}
	return true
}

func familySnapshot(t *tracker.StreamTracker, rb readBackStatus) familyStatus {
	snap := t.Snapshot()
	return familyStatus{
		DesiredValues: t.DesiredValues(),
		Entries:       snap.Entries,
		Tombstones:    snap.Tombstones,
		Metrics:       snap.Metrics,
		ReadBack:      rb,
	}
}

// handleStatus serves a pure in-memory snapshot. It never fetches upstream
// and never touches the stream cursor: inspecting state must not steal
// deltas from the real bouncer.
func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authorizeStatus(w, r) {
		return
	}
	h.streamMu.Lock()
	gate := gateStatus{
		Stale:         h.gateStale,
		StaleSince:    h.gateStaleSince,
		Reason:        h.gateReason,
		LastGoodRawV4: h.lastGoodRawV4,
		LastGoodRawV6: h.lastGoodRawV6,
		LastGoodAt:    h.lastGoodAt,
		Source:        h.snapshotSource,
	}
	h.streamMu.Unlock()

	rbV4, rbV6 := h.readBackStatuses()
	resp := statusResponse{
		SchemaVersion:        StatusSchemaVersion,
		GeneratedAt:          h.now(),
		HiddenClaimsPossible: true,
		Gate:                 gate,
		IPv4:                 familySnapshot(h.streamTracker, rbV4),
		IPv6:                 familySnapshot(h.streamTrackerV6, rbV6),
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// whyResponse separates the four layers an operator or agent must not
// conflate: observed decision claims, desired selection, delivered state,
// and verified firewall state (daemon ipset read-back when available,
// unknown otherwise; the CLI merges its own local read-back).
type whyResponse struct {
	SchemaVersion        int           `json:"schema_version"`
	Value                string        `json:"value"`
	Known                bool          `json:"known"`
	HiddenClaimsPossible bool          `json:"hidden_claims_possible"`
	Decision             decisionLayer `json:"decision"`
	Desired              desiredLayer  `json:"desired"`
	Applied              appliedLayer  `json:"applied"`
	Verified             verifiedLayer `json:"verified"`
	GateStale            bool          `json:"gate_stale"`
}

type decisionLayer struct {
	Claims []tracker.Claim `json:"claims,omitempty"`
}

type desiredLayer struct {
	Selected bool   `json:"selected"`
	Reason   string `json:"reason"`
}

type appliedLayer struct {
	DeliveredAt    time.Time `json:"delivered_at,omitempty"`
	Pending        bool      `json:"pending"`
	PendingSince   time.Time `json:"pending_since,omitempty"`
	PendingAgeSecs float64   `json:"pending_age_seconds,omitempty"`
}

type verifiedLayer struct {
	State     string    `json:"state"` // read_back when verified, else unknown
	Present   *bool     `json:"present,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitempty"`
}

func (h *Handler) handleStatusIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authorizeStatus(w, r) {
		return
	}
	value := r.URL.Query().Get("value")
	if value == "" {
		http.Error(w, "value query parameter is required", http.StatusBadRequest)
		return
	}
	tr := h.streamTracker
	if strings.Contains(value, ":") {
		tr = h.streamTrackerV6
	}
	entry, tombstone, known := tr.Lookup(value)

	resp := whyResponse{
		SchemaVersion:        StatusSchemaVersion,
		Value:                tracker.CanonicalValue(value),
		Known:                known,
		HiddenClaimsPossible: true,
		Verified:             verifiedLayer{State: "unknown"},
	}
	h.streamMu.Lock()
	resp.GateStale = h.gateStale
	h.streamMu.Unlock()

	if tombstone != nil {
		resp.Desired = desiredLayer{Selected: false, Reason: tracker.ReasonDeleted}
		resp.Applied = appliedLayer{
			DeliveredAt:    tombstone.DeliveredAt,
			Pending:        tombstone.Pending,
			PendingSince:   tombstone.PendingSince,
			PendingAgeSecs: tombstone.PendingAgeSecs,
		}
		if tombstone.VerifiedPresent != nil {
			resp.Verified = verifiedLayer{State: "read_back", Present: tombstone.VerifiedPresent, CheckedAt: tombstone.VerifiedAt}
		}
	} else {
		resp.Decision = decisionLayer{Claims: entry.Claims}
		resp.Desired = desiredLayer{Selected: entry.Desired, Reason: entry.Reason}
		resp.Applied = appliedLayer{
			DeliveredAt:    entry.DeliveredAt,
			Pending:        entry.Pending,
			PendingSince:   entry.PendingSince,
			PendingAgeSecs: entry.PendingAgeSecs,
		}
		if entry.VerifiedPresent != nil {
			resp.Verified = verifiedLayer{State: "read_back", Present: entry.VerifiedPresent, CheckedAt: entry.VerifiedAt}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}
