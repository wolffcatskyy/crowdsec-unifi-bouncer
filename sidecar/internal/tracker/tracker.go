// Package tracker implements claims-based stream decision capping.
//
// The CrowdSec LAPI streaming endpoint (/v1/decisions/stream) operates in two modes:
//   - startup=true: Full sync — returns all active decisions at once
//   - startup=false: Incremental — returns only new/deleted decisions since last poll
//
// Every observed decision is a claim on a value. A value is desired while at
// least one selected claim remains; deleting one decision releases only that
// claim and must not lift enforcement owned by another claim. Capacity counts
// are derived from the claim set, never maintained as a separate counter that
// can drift from it.
//
// LOCAL decisions (origin: crowdsec, cscli) are always selected. Nonlocal
// baseline decisions that survive full-sync scoring are selected. Incremental
// nonlocal decisions are selected subject to the configured cap:
//   - "cap": stop selecting new nonlocal values once at the limit
//   - "evict": rotate the oldest selected incremental claim out of the
//     selection (bookkeeping only; no deletion is synthesized downstream)
package tracker

import (
	"fmt"
	"log/slog"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/lapi"
)

// EvictionMode controls what happens when nonlocal decisions exceed the cap.
type EvictionMode string

const (
	// ModeCap stops selecting new nonlocal decisions once the limit is reached.
	ModeCap EvictionMode = "cap"
	// ModeEvict rotates the oldest selected incremental claim out of selection.
	ModeEvict EvictionMode = "evict"
)

// Selection reasons recorded on claims and entries.
const (
	ReasonLocal       = "local"
	ReasonBaseline    = "baseline"
	ReasonCapacity    = "capacity"
	ReasonEvicted     = "evicted_bookkeeping"
	ReasonScore       = "capacity_score"
	ReasonSelected    = "selected"
	ReasonDeleted     = "deleted"
	ReasonUnknown     = "unknown"
	ReasonUnsupported = "unsupported_type"
)

var localOrigins = map[string]bool{
	"crowdsec": true,
	"cscli":    true,
}

// IsLocalOrigin returns true if the given origin represents a local decision
// that is always selected regardless of the nonlocal cap.
func IsLocalOrigin(origin string) bool {
	return localOrigins[origin]
}

// ClaimKey identifies one decision claim. UUID wins when present; otherwise
// the LAPI decision ID plus provenance. The value is part of the fallback so
// ID reuse across values cannot release the wrong claim.
func ClaimKey(d lapi.Decision) string {
	if d.UUID != "" {
		return "uuid:" + d.UUID
	}
	if d.ID != 0 {
		return fmt.Sprintf("id:%d|%s|%s|%s", d.ID, d.Origin, d.Scenario, d.Value)
	}
	return fmt.Sprintf("anon:%s|%s|%s|%s", d.Origin, d.Scenario, d.Type, d.Value)
}

// CanonicalValue normalizes IPs and CIDRs so equivalent forms share one
// entry: IPv6 compression/case, IPv4-mapped IPv6, and CIDR host bits.
func CanonicalValue(value string) string {
	if ip := net.ParseIP(value); ip != nil {
		return ip.String()
	}
	if _, ipNet, err := net.ParseCIDR(value); err == nil {
		return ipNet.String()
	}
	return value
}

// Claim is one decision's provenance record for a value.
type Claim struct {
	Key        string    `json:"key"`
	DecisionID int       `json:"decision_id,omitempty"`
	UUID       string    `json:"uuid,omitempty"`
	Origin     string    `json:"origin"`
	Scenario   string    `json:"scenario,omitempty"`
	Type       string    `json:"type,omitempty"`
	Scope      string    `json:"scope,omitempty"`
	Local      bool      `json:"local"`
	Baseline   bool      `json:"baseline"`
	Selected   bool      `json:"selected"`
	Reason     string    `json:"reason"`
	Score      int       `json:"score,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`

	decision lapi.Decision
}

// Entry is the authoritative state for one value.
type Entry struct {
	Value           string    `json:"value"`
	Claims          []Claim   `json:"claims"`
	Desired         bool      `json:"desired"`
	Reason          string    `json:"reason"`
	Pending         bool      `json:"pending"`
	PendingSince    time.Time `json:"pending_since,omitempty"`
	PendingAgeSecs  float64   `json:"pending_age_seconds,omitempty"`
	DeliveredAt     time.Time `json:"delivered_at,omitempty"`
	VerifiedAt      time.Time `json:"verified_at,omitempty"`
	VerifiedPresent *bool     `json:"verified_present,omitempty"`
	FirstSeen       time.Time `json:"first_seen"`
	LastChange      time.Time `json:"last_change"`
}

type entry struct {
	value           string
	claims          map[string]*Claim
	pendingSince    time.Time
	deliveredAt     time.Time
	verifiedAt      time.Time
	verifiedPresent *bool
	firstSeen       time.Time
	lastChange      time.Time
}

func (e *entry) desired() bool {
	for _, c := range e.claims {
		if c.Selected {
			return true
		}
	}
	return false
}

func (e *entry) reason() string {
	// Most explanatory selected reason first, then the drop reason.
	for _, want := range []string{ReasonLocal, ReasonBaseline, ReasonSelected} {
		for _, c := range e.claims {
			if c.Selected && c.Reason == want {
				return want
			}
		}
	}
	for _, c := range e.claims {
		if c.Selected {
			return c.Reason
		}
	}
	for _, want := range []string{ReasonEvicted, ReasonScore, ReasonCapacity} {
		for _, c := range e.claims {
			if c.Reason == want {
				return want
			}
		}
	}
	return ReasonUnknown
}

func (e *entry) snapshot(now time.Time) Entry {
	claims := make([]Claim, 0, len(e.claims))
	for _, c := range e.claims {
		claims = append(claims, *c)
	}
	sort.Slice(claims, func(i, j int) bool { return claims[i].Key < claims[j].Key })
	out := Entry{
		Value:           e.value,
		Claims:          claims,
		Desired:         e.desired(),
		Reason:          e.reason(),
		PendingSince:    e.pendingSince,
		DeliveredAt:     e.deliveredAt,
		VerifiedAt:      e.verifiedAt,
		VerifiedPresent: e.verifiedPresent,
		FirstSeen:       e.firstSeen,
		LastChange:      e.lastChange,
	}
	if !e.pendingSince.IsZero() {
		out.Pending = true
		out.PendingAgeSecs = now.Sub(e.pendingSince).Seconds()
		if out.PendingAgeSecs < 0 {
			out.PendingAgeSecs = 0
		}
	}
	return out
}

// Tombstone records a value whose last selected claim was released, so a
// duplicate deletion is suppressed and status can explain the removal until
// read-back verifies absence.
type Tombstone struct {
	Value           string    `json:"value"`
	ReleasedClaims  []string  `json:"released_claims"`
	Reason          string    `json:"reason"`
	Pending         bool      `json:"pending"`
	PendingSince    time.Time `json:"pending_since,omitempty"`
	PendingAgeSecs  float64   `json:"pending_age_seconds,omitempty"`
	DeliveredAt     time.Time `json:"delivered_at,omitempty"`
	VerifiedAt      time.Time `json:"verified_at,omitempty"`
	VerifiedPresent *bool     `json:"verified_present,omitempty"`
	DeletedAt       time.Time `json:"deleted_at"`
}

type tombstone struct {
	value           string
	releasedClaims  map[string]struct{}
	pendingSince    time.Time
	deliveredAt     time.Time
	verifiedAt      time.Time
	verifiedPresent *bool
	deletedAt       time.Time
}

func (tb *tombstone) snapshot(now time.Time) Tombstone {
	keys := make([]string, 0, len(tb.releasedClaims))
	for k := range tb.releasedClaims {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := Tombstone{
		Value:           tb.value,
		ReleasedClaims:  keys,
		Reason:          ReasonDeleted,
		PendingSince:    tb.pendingSince,
		DeliveredAt:     tb.deliveredAt,
		VerifiedAt:      tb.verifiedAt,
		VerifiedPresent: tb.verifiedPresent,
		DeletedAt:       tb.deletedAt,
	}
	if !tb.pendingSince.IsZero() {
		out.Pending = true
		out.PendingAgeSecs = now.Sub(tb.pendingSince).Seconds()
		if out.PendingAgeSecs < 0 {
			out.PendingAgeSecs = 0
		}
	}
	return out
}

// Snapshot is a point-in-time view of tracker state for status reporting.
type Snapshot struct {
	Entries    []Entry     `json:"entries"`
	Tombstones []Tombstone `json:"tombstones,omitempty"`
	Metrics    Metrics     `json:"metrics"`
}

// StreamTracker owns the authoritative claim set for one address family.
type StreamTracker struct {
	mu           sync.Mutex
	maxDecisions int
	totalCap     bool
	mode         EvictionMode
	logger       *slog.Logger
	now          func() time.Time

	entries    map[string]*entry
	tombstones map[string]*tombstone
	// baselined is set once a full sync has been installed. Before that
	// (for example after a sidecar restart while the bouncer keeps polling)
	// unknown deletions pass through so unbans are not lost.
	baselined bool

	decisionsPassed  atomic.Int64
	decisionsDropped atomic.Int64
	evictions        atomic.Int64
	fullSyncs        atomic.Int64
	lastFullSync     atomic.Int64
}

// Metrics contains stream tracker statistics. Counts are derived from the
// claim set at read time.
type Metrics struct {
	DecisionsPassed  int64  `json:"decisions_passed"`
	DecisionsDropped int64  `json:"decisions_dropped"`
	Evictions        int64  `json:"evictions"`
	FullSyncs        int64  `json:"full_syncs"`
	LastFullSync     int64  `json:"last_full_sync"`
	CAPICount        int    `json:"capi_count"` // selected incremental nonlocal values (default scope)
	BaseCount        int    `json:"base_count"` // selected baseline nonlocal values
	MaxDecisions     int    `json:"max_decisions"`
	EvictionMode     string `json:"eviction_mode"`
	Entries          int    `json:"entries"`
	Claims           int    `json:"claims"`
	Desired          int    `json:"desired"`
	Pending          int    `json:"pending"`
	DroppedCapacity  int    `json:"dropped_capacity"`
	Tombstones       int    `json:"tombstones"`
}

// New creates a StreamTracker.
func New(maxDecisions int, mode EvictionMode, logger *slog.Logger) *StreamTracker {
	return NewWithScope(maxDecisions, mode, false, logger)
}

// NewWithScope adds opt-in total accounting. Callers must reject total+evict
// and wait for a real downstream startup full sync before admitting deltas.
func NewWithScope(maxDecisions int, mode EvictionMode, totalCap bool, logger *slog.Logger) *StreamTracker {
	if mode == "" {
		mode = ModeCap
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &StreamTracker{
		maxDecisions: maxDecisions,
		totalCap:     totalCap,
		mode:         mode,
		logger:       logger,
		now:          time.Now,
		entries:      make(map[string]*entry),
		tombstones:   make(map[string]*tombstone),
	}
}

// Reset clears all tracking state.
func (t *StreamTracker) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries = make(map[string]*entry)
	t.tombstones = make(map[string]*tombstone)
	t.fullSyncs.Add(1)
	t.lastFullSync.Store(t.now().Unix())
	t.logger.Info("stream tracker reset (full sync)")
}

func (t *StreamTracker) entryFor(value string, now time.Time) *entry {
	value = CanonicalValue(value)
	e, ok := t.entries[value]
	if !ok {
		e = &entry{
			value:      value,
			claims:     make(map[string]*Claim),
			firstSeen:  now,
			lastChange: now,
		}
		t.entries[value] = e
		// A live value supersedes any removal tombstone.
		delete(t.tombstones, value)
	}
	return e
}

func claimFrom(d lapi.Decision, baseline, selected bool, reason string, now time.Time) *Claim {
	c := &Claim{
		Key:        ClaimKey(d),
		DecisionID: d.ID,
		UUID:       d.UUID,
		Origin:     d.Origin,
		Scenario:   d.Scenario,
		Type:       d.Type,
		Scope:      d.Scope,
		Local:      IsLocalOrigin(d.Origin),
		Baseline:   baseline,
		Selected:   selected,
		Reason:     reason,
		Score:      d.Score,
		FirstSeen:  now,
		LastSeen:   now,
		decision:   d,
	}
	if d.ParsedDuration > 0 {
		c.ExpiresAt = now.Add(d.ParsedDuration)
	}
	return c
}

func (t *StreamTracker) upsertClaim(d lapi.Decision, baseline, selected bool, reason string, now time.Time) (*entry, *Claim) {
	e := t.entryFor(d.Value, now)
	key := ClaimKey(d)
	c, ok := e.claims[key]
	if !ok {
		c = claimFrom(d, baseline, selected, reason, now)
		e.claims[key] = c
	} else {
		c.LastSeen = now
		c.Score = d.Score
		c.decision = d
		if d.ParsedDuration > 0 {
			c.ExpiresAt = now.Add(d.ParsedDuration)
		}
		if baseline {
			c.Baseline = true
		}
		// Selection only ever upgrades here; eviction and deletion are the
		// explicit downgrade paths.
		if selected && !c.Selected {
			c.Selected = true
			c.Reason = reason
		}
	}
	e.lastChange = now
	return e, c
}

// markPending records a desired-state transition that read-back has not yet
// verified. The earliest pending timestamp wins so age measures the oldest
// unverified transition.
func (e *entry) markPending(now time.Time) {
	if e.pendingSince.IsZero() {
		e.pendingSince = now
	}
	e.lastChange = now
}

// budgetUsed derives cap occupancy from the claim set. Default scope counts
// unique values with a selected incremental nonlocal claim and no selected
// baseline/local claim. Total scope counts every unique selected nonlocal
// value. Local values never consume budget.
func (t *StreamTracker) budgetUsed() int {
	used := 0
	for _, e := range t.entries {
		var selectedNonlocal, selectedBaseline, selectedLocal, selectedIncremental bool
		for _, c := range e.claims {
			if !c.Selected {
				continue
			}
			if c.Local {
				selectedLocal = true
				continue
			}
			selectedNonlocal = true
			if c.Baseline {
				selectedBaseline = true
			} else {
				selectedIncremental = true
			}
		}
		if selectedLocal || !selectedNonlocal {
			continue
		}
		if t.totalCap {
			used++
		} else if selectedIncremental && !selectedBaseline {
			used++
		}
	}
	return used
}

func (t *StreamTracker) counts() (capiCount, baseCount, claims, desired, pending, dropped int) {
	for _, e := range t.entries {
		claims += len(e.claims)
		if e.desired() {
			desired++
		} else {
			dropped++
		}
		if !e.pendingSince.IsZero() {
			pending++
		}
		var selectedNonlocal, selectedBaseline, selectedLocal, selectedIncremental bool
		for _, c := range e.claims {
			if !c.Selected || c.Local {
				if c.Selected && c.Local {
					selectedLocal = true
				}
				continue
			}
			selectedNonlocal = true
			if c.Baseline {
				selectedBaseline = true
			} else {
				selectedIncremental = true
			}
		}
		if selectedBaseline && !selectedLocal {
			baseCount++
		}
		if selectedNonlocal && selectedIncremental && !selectedBaseline && !selectedLocal {
			capiCount++
		}
	}
	for _, tb := range t.tombstones {
		if !tb.pendingSince.IsZero() {
			pending++
		}
	}
	return
}

// evictOldest rotates the oldest selected incremental nonlocal claim out of
// selection. Bookkeeping only: no downstream deletion is synthesized, so a
// value that may also enforce a hidden local ban stays in the ipset until it
// expires or the next full sync (issue #81).
func (t *StreamTracker) evictOldest(now time.Time) bool {
	var victim *entry
	var victimClaim *Claim
	for _, e := range t.entries {
		// Only evict where it actually frees a budget slot: the entry is
		// desired solely by one selected incremental nonlocal claim.
		selected := 0
		for _, c := range e.claims {
			if c.Selected {
				selected++
			}
		}
		if selected != 1 {
			continue
		}
		for _, c := range e.claims {
			if !c.Selected || c.Local || c.Baseline {
				continue
			}
			if victimClaim == nil || c.FirstSeen.Before(victimClaim.FirstSeen) ||
				(c.FirstSeen.Equal(victimClaim.FirstSeen) && c.Key < victimClaim.Key) {
				victim, victimClaim = e, c
			}
		}
	}
	if victimClaim == nil {
		return false
	}
	victimClaim.Selected = false
	victimClaim.Reason = ReasonEvicted
	victim.lastChange = now
	if !victim.desired() {
		// Desired off, but enforcement may still be present downstream.
		// That divergence is pending until read-back or full sync settles it.
		victim.markPending(now)
	}
	t.logger.Debug("stream cap: evicted oldest nonlocal claim",
		"value", victim.value, "claim", victimClaim.Key)
	return true
}

// releaseClaim removes one claim. It reports whether a downstream deletion
// should be sent: only when the released claim was selected and no selected
// claim remains. Remaining unselected claims keep the entry for explanation
// but do not keep enforcement.
func (t *StreamTracker) releaseClaim(d lapi.Decision, now time.Time) (sendDeletion bool, refresh *lapi.Decision) {
	key := ClaimKey(d)
	value := CanonicalValue(d.Value)
	e, ok := t.entries[value]
	if !ok {
		// Unknown value. A duplicate of an already-released claim is
		// suppressed; a genuinely unknown upstream deletion passes through
		// exactly as before claims existed.
		if tb, seen := t.tombstones[value]; seen {
			if _, dup := tb.releasedClaims[key]; dup {
				return false, nil
			}
			tb.releasedClaims[key] = struct{}{}
			return false, nil
		}
		// With a baseline, a value this sidecar never saw is held: a value
		// deletion could remove a hidden local or foreign entry. Without
		// one it may have been delivered before a restart, so pass it on.
		t.tombstones[value] = &tombstone{
			value:          value,
			releasedClaims: map[string]struct{}{key: {}},
			pendingSince:   now,
			deletedAt:      now,
		}
		return !t.baselined, nil
	}
	c, ok := e.claims[key]
	if !ok {
		// Known value, unknown claim. The deduplicated stream can hide
		// claims, so this deletion may belong to a claim we never saw.
		// Hold it exactly like an unknown value, whether or not a
		// selected claim remains: sending a value deletion for a claim
		// this sidecar never observed could remove a hidden local or
		// foreign entry, including when every visible claim is dropped.
		t.logger.Debug("stream: holding deletion for unknown claim on known value",
			"value", d.Value, "claim", key, "desired", e.desired())
		return false, nil
	}
	wasSelected := c.Selected
	// Non-ban and simulated decisions are forwarded unselected, so their
	// deletions must be forwarded too.
	delivered := wasSelected || c.Reason == ReasonUnsupported
	delete(e.claims, key)
	e.lastChange = now
	if len(e.claims) == 0 {
		delete(t.entries, value)
		if delivered {
			t.tombstones[value] = &tombstone{
				value:          value,
				releasedClaims: map[string]struct{}{key: {}},
				pendingSince:   now,
				deletedAt:      now,
			}
			return true, nil
		}
		return false, nil
	}
	if delivered && !e.desired() {
		e.markPending(now)
		return true, nil
	}
	if wasSelected && e.desired() {
		// Refresh from the selected claim that lasts longest, so the kernel
		// timeout tracks the survivors and not the deleted claim. A claim
		// without an expiry outlasts any timed one.
		var best *Claim
		for _, c := range e.claims {
			if !c.Selected {
				continue
			}
			if best == nil || outlasts(c, best) {
				best = c
			}
		}
		if best != nil {
			d := best.decision
			if !best.ExpiresAt.IsZero() {
				remaining := best.ExpiresAt.Sub(now)
				if remaining <= 0 {
					return false, nil
				}
				d.Duration = remaining.Round(time.Second).String()
				d.ParsedDuration = remaining
			}
			return false, &d
		}
	}
	return false, nil
}

// outlasts reports whether claim a is enforced longer than claim b.
func outlasts(a, b *Claim) bool {
	if a.ExpiresAt.IsZero() || b.ExpiresAt.IsZero() {
		return a.ExpiresAt.IsZero() && !b.ExpiresAt.IsZero()
	}
	return a.ExpiresAt.After(b.ExpiresAt)
}

// FilterStream processes an incremental batch and returns the new decisions
// to deliver downstream plus the deletions to deliver. Deletions are filtered
// by claim ownership: a deletion that releases one claim while another
// selected claim remains is not sent downstream.
func (t *StreamTracker) FilterStream(stream *lapi.DecisionStream) (kept, deleted []lapi.Decision) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.pruneExpired(now)

	newValues := make(map[string]struct{}, len(stream.New))
	for _, d := range stream.New {
		newValues[CanonicalValue(d.Value)] = struct{}{}
	}
	for _, d := range stream.Deleted {
		send, refresh := t.releaseClaim(d, now)
		if _, readded := newValues[CanonicalValue(d.Value)]; readded {
			// Delete+new in one batch: the new decision refreshes the
			// value; sending the deletion risks downstream ordering
			// removing the refreshed entry.
			send = false
			refresh = nil
		}
		if send {
			deleted = append(deleted, d)
		}
		if refresh != nil {
			kept = append(kept, *refresh)
		}
	}

	used := t.budgetUsed()
	for _, d := range stream.New {
		if d.Simulated || (d.Type != "" && d.Type != "ban") {
			// Recorded for explanation, never selected: only ban
			// decisions hold an ipset claim. Forwarded unchanged to
			// preserve existing downstream behavior.
			t.upsertClaim(d, false, false, ReasonUnsupported, now)
			kept = append(kept, d)
			t.decisionsPassed.Add(1)
			continue
		}
		if IsLocalOrigin(d.Origin) {
			e, _ := t.upsertClaim(d, false, true, ReasonLocal, now)
			e.markPending(now)
			kept = append(kept, d)
			t.decisionsPassed.Add(1)
			continue
		}

		if e, ok := t.entries[CanonicalValue(d.Value)]; ok && e.desired() {
			// Already desired via another claim: this claim rides along
			// selected and consumes no new budget slot. Dropping it would
			// let the older claim expire and remove a value still meant
			// to be enforced.
			ent, _ := t.upsertClaim(d, false, true, ReasonSelected, now)
			ent.markPending(now)
			kept = append(kept, d)
			t.decisionsPassed.Add(1)
			continue
		}

		if used < t.maxDecisions {
			e, _ := t.upsertClaim(d, false, true, ReasonSelected, now)
			e.markPending(now)
			used++
			kept = append(kept, d)
			t.decisionsPassed.Add(1)
			continue
		}

		if t.mode == ModeEvict && !t.totalCap && t.evictOldest(now) {
			e, _ := t.upsertClaim(d, false, true, ReasonSelected, now)
			e.markPending(now)
			kept = append(kept, d)
			t.decisionsPassed.Add(1)
			t.evictions.Add(1)
			continue
		}

		// At cap: record the claim as dropped so status/why can explain it.
		t.upsertClaim(d, false, false, ReasonCapacity, now)
		t.decisionsDropped.Add(1)
		t.logger.Debug("stream cap: dropped nonlocal decision",
			"value", d.Value, "max", t.maxDecisions)
	}
	return kept, deleted
}

// FilterStreamDecisions is the legacy wrapper returning only kept decisions.
func (t *StreamTracker) FilterStreamDecisions(stream *lapi.DecisionStream) []lapi.Decision {
	kept, _ := t.FilterStream(stream)
	return kept
}

// ReplaceBaseline installs a full-sync snapshot as the authoritative claim
// set. selected decisions are desired; dropped decisions are recorded as
// capacity_score claims so why can explain them. Baseline nonlocal claims do
// not consume the incremental budget in default scope.
func (t *StreamTracker) ReplaceBaseline(selected, dropped []lapi.Decision) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.entries = make(map[string]*entry)
	t.tombstones = make(map[string]*tombstone)
	t.baselined = true
	for _, d := range dropped {
		reason := ReasonScore
		if IsLocalOrigin(d.Origin) {
			// A local decision dropped by scoring is a configuration
			// emergency, but the snapshot is still recorded faithfully.
			reason = ReasonScore
		}
		t.upsertClaim(d, true, false, reason, now)
	}
	for _, d := range selected {
		reason := ReasonBaseline
		if IsLocalOrigin(d.Origin) {
			reason = ReasonLocal
		}
		e, _ := t.upsertClaim(d, true, true, reason, now)
		e.markPending(now)
	}
	t.fullSyncs.Add(1)
	t.lastFullSync.Store(now.Unix())
	capi, base, _, desired, _, _ := t.counts()
	t.logger.Info("stream tracker initialized from full sync",
		"desired", desired, "base_nonlocal", base, "incremental_nonlocal", capi,
		"max_incrementals", t.maxDecisions)
}

// SetCapFromFullSync records selected full-sync decisions as the baseline.
func (t *StreamTracker) SetCapFromFullSync(decisions []lapi.Decision) {
	t.ReplaceBaseline(decisions, nil)
}

// pruneExpired releases claims whose derived expiry has passed. Expiry
// never synthesizes a downstream deletion; the kernel timeout and the next
// full sync settle enforcement.
func (t *StreamTracker) pruneExpired(now time.Time) {
	for value, e := range t.entries {
		changed := false
		for key, c := range e.claims {
			if !c.ExpiresAt.IsZero() && !c.ExpiresAt.After(now) {
				delete(e.claims, key)
				changed = true
			}
		}
		if !changed {
			continue
		}
		e.lastChange = now
		if len(e.claims) == 0 {
			delete(t.entries, value)
		} else if !e.desired() {
			e.markPending(now)
		}
	}
}

// MarkDelivered records successful delivery of a downstream response.
// Pending clears only on read-back verification, never on delivery.
func (t *StreamTracker) MarkDelivered(newValues, deletedValues []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for _, v := range newValues {
		if e, ok := t.entries[CanonicalValue(v)]; ok {
			e.deliveredAt = now
		}
	}
	for _, v := range deletedValues {
		value := CanonicalValue(v)
		if e, ok := t.entries[value]; ok {
			e.deliveredAt = now
		}
		if tb, ok := t.tombstones[value]; ok {
			tb.deliveredAt = now
		}
	}
}

// DesiredValues returns the sorted desired value set.
func (t *StreamTracker) DesiredValues() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	values := make([]string, 0, len(t.entries))
	for _, e := range t.entries {
		if e.desired() {
			values = append(values, e.value)
		}
	}
	sort.Strings(values)
	return values
}

// Lookup returns the entry or tombstone for a value, if known.
func (t *StreamTracker) Lookup(value string) (Entry, *Tombstone, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.pruneExpired(now)
	value = CanonicalValue(value)
	if e, ok := t.entries[value]; ok {
		return e.snapshot(now), nil, true
	}
	if tb, ok := t.tombstones[value]; ok {
		snap := tb.snapshot(now)
		return Entry{Value: value, Reason: ReasonDeleted}, &snap, true
	}
	return Entry{Value: value, Reason: ReasonUnknown}, nil, false
}

// Snapshot returns all entries and tombstones, sorted by value.
func (t *StreamTracker) Snapshot() Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.pruneExpired(now)
	snap := Snapshot{Metrics: t.metricsLocked()}
	for _, e := range t.entries {
		snap.Entries = append(snap.Entries, e.snapshot(now))
	}
	for _, tb := range t.tombstones {
		snap.Tombstones = append(snap.Tombstones, tb.snapshot(now))
	}
	sort.Slice(snap.Entries, func(i, j int) bool { return snap.Entries[i].Value < snap.Entries[j].Value })
	sort.Slice(snap.Tombstones, func(i, j int) bool { return snap.Tombstones[i].Value < snap.Tombstones[j].Value })
	return snap
}

// InvalidateReadBack drops earlier verification results after a failed
// read-back, so status reports unknown. Pending state is left unchanged.
func (t *StreamTracker) InvalidateReadBack() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, e := range t.entries {
		e.verifiedAt, e.verifiedPresent = time.Time{}, nil
	}
	for _, tb := range t.tombstones {
		tb.verifiedAt, tb.verifiedPresent = time.Time{}, nil
	}
}

// ApplyReadBack records an ipset read-back: present is the managed set's
// actual membership. Desired entries found present and tombstones found
// absent stop pending and become verified. Divergence stays pending.
// Foreign members are the caller's to report; nothing is deleted here.
func (t *StreamTracker) ApplyReadBack(present map[string]struct{}) (missing, foreign []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	canonicalPresent := make(map[string]struct{}, len(present))
	for v := range present {
		canonicalPresent[CanonicalValue(v)] = struct{}{}
	}
	present = canonicalPresent
	desired := make(map[string]struct{})
	for _, e := range t.entries {
		if !e.desired() {
			_, found := present[e.value]
			e.verifiedAt = now
			e.verifiedPresent = &found
			if !found {
				e.pendingSince = time.Time{}
			}
			continue
		}
		desired[e.value] = struct{}{}
		_, found := present[e.value]
		e.verifiedAt = now
		e.verifiedPresent = &found
		if found {
			e.pendingSince = time.Time{}
		} else {
			missing = append(missing, e.value)
			if e.pendingSince.IsZero() {
				e.pendingSince = now
			}
		}
	}
	for _, tb := range t.tombstones {
		_, found := present[tb.value]
		tb.verifiedAt = now
		tb.verifiedPresent = &found
		if !found {
			tb.pendingSince = time.Time{}
		}
	}
	for value := range present {
		if _, ok := desired[value]; !ok {
			foreign = append(foreign, value)
		}
	}
	sort.Strings(missing)
	sort.Strings(foreign)
	return missing, foreign
}

func (t *StreamTracker) metricsLocked() Metrics {
	capi, base, claims, desired, pending, dropped := t.counts()
	return Metrics{
		DecisionsPassed:  t.decisionsPassed.Load(),
		DecisionsDropped: t.decisionsDropped.Load(),
		Evictions:        t.evictions.Load(),
		FullSyncs:        t.fullSyncs.Load(),
		LastFullSync:     t.lastFullSync.Load(),
		CAPICount:        capi,
		BaseCount:        base,
		MaxDecisions:     t.maxDecisions,
		EvictionMode:     string(t.mode),
		Entries:          len(t.entries),
		Claims:           claims,
		Desired:          desired,
		Pending:          pending,
		DroppedCapacity:  dropped,
		Tombstones:       len(t.tombstones),
	}
}

// GetMetrics returns current tracker metrics, derived from the claim set.
func (t *StreamTracker) GetMetrics() Metrics {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.metricsLocked()
}
