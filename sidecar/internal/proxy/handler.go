// Package proxy implements the HTTP proxy handler.
package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/abuseipdb"
	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/config"
	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/ipset"
	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/lapi"
	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/scorer"
	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/tracker"
)

var errGateHeld = errors.New("reconcile gate: suspicious snapshot held")

// Handler handles HTTP requests and proxies to the upstream LAPI.
type Handler struct {
	cfg             *config.Config
	client          *lapi.Client
	scorer          *scorer.Scorer
	logger          *slog.Logger
	startTime       time.Time
	passthroughHTTP *http.Client

	// Cache
	cacheMu     sync.RWMutex
	cache       []lapi.Decision
	cacheTime   time.Time
	cacheStats  scorer.Stats
	cacheHits   int64
	cacheMisses int64

	// Metrics
	metricsMu        sync.RWMutex
	totalRequests    int64
	failedRequests   int64
	upstreamLatency  time.Duration
	lastUpstreamCall time.Time

	// Effectiveness tracking
	droppedIPs   map[string]struct{}
	droppedIPsMu sync.RWMutex

	// False-negative detection
	falseNegativesTotal    atomic.Int64
	falseNegativeLastCheck atomic.Int64 // unix timestamp

	// Stream-aware decision capping (per address family: the device keeps
	// separate v4/v6 ipsets with separate maxelem, so caps are independent)
	streamMu          sync.Mutex // serializes every stream state transition
	streamInitialized bool
	streamSeen        bool // a stream request has arrived; guarded by streamMu
	streamTracker     *tracker.StreamTracker
	streamTrackerV6   *tracker.StreamTracker

	// Reconcile gate: last accepted full-sync shape. A suspicious empty or
	// sharply shrunk snapshot is held (503) instead of stripping
	// enforcement; two consistent snapshots at least gateConfirmDelay apart
	// accept a genuine shrink.
	now            func() time.Time
	lastGoodRawV4  int
	lastGoodRawV6  int
	lastGoodAt     time.Time
	suspectRawV4   int
	suspectRawV6   int
	suspectSince   time.Time
	gateStale      bool
	gateStaleSince time.Time
	gateReason     string
	snapshotSource string

	// AbuseIPDB reporter
	abuseReporter *abuseipdb.Reporter

	// Background checks
	bgCancel context.CancelFunc
	bgWg     sync.WaitGroup

	// ipset read-back: injectable for tests. Unavailable reads degrade
	// verified state to unknown; they never verify or stall enforcement.
	readIPSet  func(ctx context.Context, name string) ipset.Set
	readBackMu sync.RWMutex
	readBackV4 readBackStatus
	readBackV6 readBackStatus
}

type readBackStatus struct {
	Set          string    `json:"set"`
	Available    bool      `json:"available"`
	CheckedAt    time.Time `json:"checked_at,omitempty"`
	Entries      int       `json:"entries"`
	MissingCount int       `json:"missing_count"`
	ForeignCount int       `json:"foreign_count"`
	Error        string    `json:"error,omitempty"`
}

// New creates a new Handler.
func New(cfg *config.Config, logger *slog.Logger) *Handler {
	tlsCfg, err := lapi.BuildTLSConfig(lapi.TLSOptions{
		CACertPath:         cfg.UpstreamTLS.CACertPath,
		ClientCertPath:     cfg.UpstreamTLS.ClientCertPath,
		ClientKeyPath:      cfg.UpstreamTLS.ClientKeyPath,
		InsecureSkipVerify: cfg.UpstreamTLS.InsecureSkipVerify,
	})
	if err != nil {
		// Fail soft on startup: log loudly and fall back to default TLS so the
		// error is visible per request rather than crashing the sidecar.
		logger.Error("upstream TLS config invalid; using default TLS settings", "error", err)
		tlsCfg = nil
	}
	if cfg.UpstreamTLS.InsecureSkipVerify {
		logger.Warn("upstream_tls.insecure_skip_verify is enabled; LAPI certificate is NOT verified")
	}
	passthroughTransport := &http.Transport{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 5,
		IdleConnTimeout:     90 * time.Second,
		TLSClientConfig:     tlsCfg,
	}
	return &Handler{
		cfg:       cfg,
		client:    lapi.NewClientWithTLS(cfg.UpstreamLAPIURL, cfg.UpstreamLAPIKey, cfg.UpstreamTimeout, tlsCfg),
		scorer:    scorer.New(&cfg.Scoring),
		logger:    logger,
		startTime: time.Now(),
		passthroughHTTP: &http.Client{
			Timeout:   30 * time.Second,
			Transport: passthroughTransport,
		},
		now:             time.Now,
		streamTracker:   tracker.NewWithScope(cfg.MaxDecisions, tracker.EvictionMode(cfg.EvictionMode), cfg.CapScope == "total", logger),
		streamTrackerV6: tracker.NewWithScope(cfg.EffectiveMaxDecisionsV6(), tracker.EvictionMode(cfg.EvictionMode), cfg.CapScope == "total", logger),
		abuseReporter:   abuseipdb.New(cfg.AbuseIPDB, logger),
		readIPSet:       ipset.Read,
	}
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.metricsMu.Lock()
	h.totalRequests++
	h.metricsMu.Unlock()

	switch r.URL.Path {
	case "/v1/decisions":
		h.handleDecisions(w, r)
	case "/v1/decisions/stream":
		h.handleDecisionsStream(w, r)
	case "/sidecar/status":
		h.handleStatus(w, r)
	case "/sidecar/status/ip", "/sidecar/why":
		h.handleStatusIP(w, r)
	case h.cfg.Health.Path:
		if h.cfg.Health.Enabled {
			h.handleHealth(w, r)
		} else {
			http.NotFound(w, r)
		}
	case h.cfg.Metrics.Path:
		if h.cfg.Metrics.Enabled {
			h.handleMetrics(w, r)
		} else {
			http.NotFound(w, r)
		}
	default:
		// Proxy unknown paths directly to upstream
		h.proxyPassthrough(w, r)
	}
}

// handleDecisions handles GET /v1/decisions
func (h *Handler) handleDecisions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ctx := r.Context()

	// Only an unfiltered query is an authoritative full snapshot. A
	// filtered or diagnostic query must never replace tracker state,
	// poison reconcile-gate counts, or populate the cache served to
	// unfiltered callers, so it bypasses cache read and write entirely.
	authoritative := len(r.URL.Query()) == 0
	var decisions []lapi.Decision
	var stats scorer.Stats
	fromCache := false
	if authoritative {
		decisions, stats, fromCache = h.getCachedDecisions()
	}
	if !fromCache {
		var err error
		decisions, stats, err = h.fetchAndScoreDecisions(ctx, r.URL.Query(), authoritative)
		if errors.Is(err, errGateHeld) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			h.logger.Error("failed to fetch decisions", "error", err)
			h.metricsMu.Lock()
			h.failedRequests++
			h.metricsMu.Unlock()
			http.Error(w, "failed to fetch decisions from upstream", http.StatusBadGateway)
			return
		}

		if authoritative {
			h.setCachedDecisions(decisions, stats)
		}

		h.logger.Info("fetched decisions from upstream",
			"total", stats.TotalDecisions,
			"returned", stats.ReturnedDecisions,
			"dropped", stats.DroppedDecisions,
			"max_score", stats.MaxScore,
			"min_score", stats.MinScore,
		)
	} else {
		h.logger.Debug("serving cached decisions",
			"count", len(decisions),
			"age", time.Since(h.cacheTime).Round(time.Second),
		)
	}

	w.Header().Set("Content-Type", "application/json")

	// Return null for empty decisions (matching LAPI behavior)
	if len(decisions) == 0 {
		w.Write([]byte("null"))
		return
	}

	if err := json.NewEncoder(w).Encode(decisions); err != nil {
		h.logger.Error("failed to encode response", "error", err)
	}
}

// scoreAndCapPerFamily scores and truncates IPv4 and IPv6 decisions
// independently, each against its own cap (max_decisions / max_decisions_v6),
// then recombines them. The device's v4 and v6 ipsets have separate maxelem,
// so a flood in one family must not evict the other.
func (h *Handler) scoreAndCapPerFamily(decisions []lapi.Decision) (kept, dropped []lapi.Decision, stats scorer.Stats) {
	v4, v6 := SplitByFamily(decisions)
	keptV4, statsV4 := h.scorer.ScoreAndTruncateWithStats(v4, h.cfg.MaxDecisions)
	keptV6, statsV6 := h.scorer.ScoreAndTruncateWithStats(v6, h.cfg.EffectiveMaxDecisionsV6())
	kept = append(keptV4, keptV6...)
	keptKeys := make(map[string]int, len(kept))
	for _, d := range kept {
		keptKeys[tracker.ClaimKey(d)]++
	}
	for _, d := range decisions {
		key := tracker.ClaimKey(d)
		if keptKeys[key] > 0 {
			keptKeys[key]--
			continue
		}
		dropped = append(dropped, d)
	}
	return kept, dropped, mergeStats(statsV4, statsV6)
}

// gateConfirmDelay is how long a suspicious shrink must persist, confirmed
// by a second consistent snapshot, before it is accepted as genuine.
const gateConfirmDelay = 5 * time.Minute

// gateCheck reports whether a full-sync snapshot may replace current state.
// Suspicious: empty after nonempty, or raw count below half the last
// accepted raw count (per family, minimum baseline 20). Held snapshots
// return false; the caller answers 503 so downstream keeps its current
// enforcement and retries. This is a heuristic: the LAPI stream carries no
// total count or checksum, so completeness cannot be proven from the body.
func (h *Handler) gateCheck(rawV4, rawV6 int) bool {
	suspicious := func(raw, last int) bool {
		if last == 0 {
			return false
		}
		return last >= 20 && raw*2 < last
	}
	// A wholly empty snapshot is always suspect. A small family emptying on
	// its own (a few IPv6 bans expiring) must not hold the other one.
	empty := rawV4+rawV6 == 0 && h.lastGoodRawV4+h.lastGoodRawV6 > 0
	if !empty && !suspicious(rawV4, h.lastGoodRawV4) && !suspicious(rawV6, h.lastGoodRawV6) {
		h.suspectSince = time.Time{}
		h.gateStale = false
		h.gateReason = ""
		return true
	}
	now := h.now()
	consistent := h.suspectSince != (time.Time{}) &&
		within20(rawV4, h.suspectRawV4) && within20(rawV6, h.suspectRawV6)
	if consistent && now.Sub(h.suspectSince) >= gateConfirmDelay {
		h.logger.Warn("reconcile gate: accepting confirmed shrunk snapshot",
			"raw_v4", rawV4, "raw_v6", rawV6,
			"last_good_v4", h.lastGoodRawV4, "last_good_v6", h.lastGoodRawV6)
		h.suspectSince = time.Time{}
		h.gateStale = false
		h.gateReason = ""
		return true
	}
	if !consistent {
		h.suspectRawV4, h.suspectRawV6, h.suspectSince = rawV4, rawV6, now
	}
	if !h.gateStale {
		h.gateStaleSince = now
	}
	h.gateStale = true
	h.gateReason = "empty_or_sharply_shrunk_snapshot_held"
	h.logger.Warn("reconcile gate: holding suspicious snapshot, enforcement unchanged",
		"raw_v4", rawV4, "raw_v6", rawV6,
		"last_good_v4", h.lastGoodRawV4, "last_good_v6", h.lastGoodRawV6)
	return false
}

func within20(a, b int) bool {
	if a == b {
		return true
	}
	if a == 0 || b == 0 {
		return false
	}
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	return diff*5 <= b
}

func (h *Handler) gateAccept(rawV4, rawV6 int, source string) {
	h.lastGoodRawV4, h.lastGoodRawV6 = rawV4, rawV6
	h.lastGoodAt = h.now()
	h.snapshotSource = source
}

// handleDecisionsStream handles GET /v1/decisions/stream
func (h *Handler) handleDecisionsStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ctx := r.Context()
	startup := r.URL.Query().Get("startup") == "true"

	h.streamMu.Lock()
	defer h.streamMu.Unlock()
	// From here on the stream consumer owns tracker and gate state.
	h.streamSeen = true
	if h.cfg.CapScope == "total" {
		// Gate BEFORE fetching: a rejected delta must not advance the LAPI cursor.
		if !startup && !h.streamInitialized {
			h.logger.Warn("total cap awaiting downstream startup sync; restart the firewall bouncer")
			http.Error(w, "total cap requires a downstream startup sync; restart the firewall bouncer", http.StatusServiceUnavailable)
			return
		}
	}

	start := time.Now()
	stream, err := h.client.GetDecisionsStream(ctx, startup)
	if err != nil {
		h.logger.Error("failed to fetch decision stream", "error", err)
		h.metricsMu.Lock()
		h.failedRequests++
		h.metricsMu.Unlock()
		http.Error(w, "failed to fetch decisions from upstream", http.StatusBadGateway)
		return
	}

	h.metricsMu.Lock()
	h.upstreamLatency = time.Since(start)
	h.lastUpstreamCall = time.Now()
	h.metricsMu.Unlock()

	if startup {
		rawV4, rawV6 := SplitByFamily(stream.New)
		if !h.gateCheck(len(rawV4), len(rawV6)) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "reconcile gate: suspicious empty or shrunk snapshot held; enforcement unchanged", http.StatusServiceUnavailable)
			return
		}
		kept, dropped, stats := h.scoreAndCapPerFamily(stream.New)
		stream.New = kept
		h.droppedIPsMu.Lock()
		h.droppedIPs = stats.DroppedIPs
		h.droppedIPsMu.Unlock()
		h.cacheMu.Lock()
		h.cacheStats = stats
		h.cacheMu.Unlock()

		syncV4, syncV6 := SplitByFamily(kept)
		dropV4, dropV6 := SplitByFamily(dropped)
		h.streamTracker.ReplaceBaseline(syncV4, dropV4)
		h.streamTrackerV6.ReplaceBaseline(syncV6, dropV6)
		h.gateAccept(len(rawV4), len(rawV6), "stream_startup")
		if h.cfg.CapScope == "total" {
			h.streamInitialized = true
		}
		stream.Deleted = nil
	} else {
		// Incremental: apply stream-aware capping per address family.
		// The trackers enforce cumulative CAPI caps between full syncs
		// while always passing through local decisions.
		newV4, newV6 := SplitByFamily(stream.New)
		delV4, delV6 := SplitByFamily(stream.Deleted)
		// Tracker evictions are bookkeeping only and must NOT augment the
		// upstream deletion list: the deduplicated stream hides local bans the
		// tracker never observed, so a synthesized deletion by value could
		// remove their ipset entries (issue #81).
		keptV4, deletedV4 := h.streamTracker.FilterStream(&lapi.DecisionStream{New: newV4, Deleted: delV4})
		keptV6, deletedV6 := h.streamTrackerV6.FilterStream(&lapi.DecisionStream{New: newV6, Deleted: delV6})
		stream.New = append(keptV4, keptV6...)
		// Deletions are claim-filtered: releasing one claim while another
		// selected claim remains sends no downstream deletion.
		stream.Deleted = append(deletedV4, deletedV6...)

		// Report new incremental decisions to AbuseIPDB (non-startup only).
		// Startup decisions are existing bans, not new detections.
		if h.abuseReporter.IsEnabled() {
			for _, d := range stream.New {
				h.abuseReporter.ReportDecision(d)
			}
		}
	}

	// Log with tracker metrics for observability
	trackerMetrics := h.streamTracker.GetMetrics()
	trackerV6Metrics := h.streamTrackerV6.GetMetrics()
	h.logger.Info("processed decision stream",
		"new", len(stream.New),
		"deleted", len(stream.Deleted),
		"startup", startup,
		"capi_count", trackerMetrics.CAPICount,
		"capi_max", trackerMetrics.MaxDecisions,
		"capi_v6_count", trackerV6Metrics.CAPICount,
		"capi_v6_max", trackerV6Metrics.MaxDecisions,
		"stream_passed", trackerMetrics.DecisionsPassed+trackerV6Metrics.DecisionsPassed,
		"stream_dropped", trackerMetrics.DecisionsDropped+trackerV6Metrics.DecisionsDropped,
	)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(stream); err != nil {
		h.logger.Error("failed to encode response", "error", err)
		return
	}
	newValues := make([]string, 0, len(stream.New))
	for _, d := range stream.New {
		newValues = append(newValues, d.Value)
	}
	deletedValues := make([]string, 0, len(stream.Deleted))
	for _, d := range stream.Deleted {
		deletedValues = append(deletedValues, d.Value)
	}
	h.streamTracker.MarkDelivered(newValues, deletedValues)
	h.streamTrackerV6.MarkDelivered(newValues, deletedValues)
}

// handleHealth handles the health check endpoint.
func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	// Check upstream LAPI health
	upstreamHealthy := true
	if err := h.client.Health(ctx); err != nil {
		h.logger.Warn("upstream LAPI health check failed", "error", err)
		upstreamHealthy = false
	}

	health := map[string]interface{}{
		"status":           "healthy",
		"uptime":           time.Since(h.startTime).String(),
		"upstream_healthy": upstreamHealthy,
	}

	if !upstreamHealthy {
		health["status"] = "degraded"
		w.WriteHeader(http.StatusServiceUnavailable)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(health)
}

// handleMetrics handles the metrics endpoint (Prometheus format).
func (h *Handler) handleMetrics(w http.ResponseWriter, r *http.Request) {
	h.metricsMu.RLock()
	totalReqs := h.totalRequests
	failedReqs := h.failedRequests
	upstreamLat := h.upstreamLatency.Seconds()
	h.metricsMu.RUnlock()

	h.cacheMu.RLock()
	cacheHits := h.cacheHits
	cacheMisses := h.cacheMisses
	cachedDecisions := len(h.cache)
	cacheStats := h.cacheStats
	h.cacheMu.RUnlock()

	topN := h.cfg.Effectiveness.TopScenarios
	if topN <= 0 {
		topN = 20
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4")

	// --- Operational metrics (existing) ---

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_requests_total Total number of requests\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_requests_total counter\n")
	fmt.Fprintf(w, "crowdsec_sidecar_requests_total %d\n", totalReqs)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_requests_failed_total Total number of failed requests\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_requests_failed_total counter\n")
	fmt.Fprintf(w, "crowdsec_sidecar_requests_failed_total %d\n", failedReqs)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_cache_hits_total Total number of cache hits\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_cache_hits_total counter\n")
	fmt.Fprintf(w, "crowdsec_sidecar_cache_hits_total %d\n", cacheHits)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_cache_misses_total Total number of cache misses\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_cache_misses_total counter\n")
	fmt.Fprintf(w, "crowdsec_sidecar_cache_misses_total %d\n", cacheMisses)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_cached_decisions Current number of cached decisions\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_cached_decisions gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_cached_decisions %d\n", cachedDecisions)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_upstream_latency_seconds Last upstream request latency\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_upstream_latency_seconds gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_upstream_latency_seconds %.3f\n", upstreamLat)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_max_decisions Configured max decisions limit\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_max_decisions gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_max_decisions %d\n", h.cfg.MaxDecisions)
	fmt.Fprintf(w, "# HELP crowdsec_sidecar_max_decisions_v6 Configured max IPv6 decisions limit\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_max_decisions_v6 gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_max_decisions_v6 %d\n", h.cfg.EffectiveMaxDecisionsV6())

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_decisions_total Total decisions from upstream\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_decisions_total gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_decisions_total %d\n", cacheStats.TotalDecisions)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_decisions_dropped Decisions dropped due to limit\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_decisions_dropped gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_decisions_dropped %d\n", cacheStats.DroppedDecisions)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_uptime_seconds Time since sidecar started\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_uptime_seconds gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_uptime_seconds %.0f\n", time.Since(h.startTime).Seconds())

	// --- Effectiveness metrics (v2.2.0) ---

	// Per-origin kept/dropped
	fmt.Fprintf(w, "# HELP crowdsec_sidecar_decisions_kept Decisions kept per origin\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_decisions_kept gauge\n")
	for origin, count := range cacheStats.OriginKept {
		fmt.Fprintf(w, "crowdsec_sidecar_decisions_kept{origin=%q} %d\n", origin, count)
	}

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_decisions_dropped_by_origin Decisions dropped per origin\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_decisions_dropped_by_origin gauge\n")
	for origin, count := range cacheStats.OriginDropped {
		fmt.Fprintf(w, "crowdsec_sidecar_decisions_dropped_by_origin{origin=%q} %d\n", origin, count)
	}

	// Per-scenario kept/dropped (top N with "other" aggregation)
	h.writeTopNMetric(w,
		"crowdsec_sidecar_scenario_kept",
		"Decisions kept per scenario (top N)",
		"gauge",
		cacheStats.ScenarioKept, topN)

	h.writeTopNMetric(w,
		"crowdsec_sidecar_scenario_dropped",
		"Decisions dropped per scenario (top N)",
		"gauge",
		cacheStats.ScenarioDropped, topN)

	// Per-feed kept/dropped for blocklist-import decisions (v2.6.0)
	h.writeTopNLabeledMetric(w,
		"crowdsec_sidecar_feed_kept",
		"blocklist-import decisions kept per source feed (top N)",
		"gauge", "feed",
		cacheStats.FeedKept, topN)

	h.writeTopNLabeledMetric(w,
		"crowdsec_sidecar_feed_dropped",
		"blocklist-import decisions dropped per source feed (top N)",
		"gauge", "feed",
		cacheStats.FeedDropped, topN)

	// Score distribution
	fmt.Fprintf(w, "# HELP crowdsec_sidecar_score_cutoff Lowest score that survived truncation\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_score_cutoff gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_score_cutoff %d\n", cacheStats.ScoreCutoff)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_score_max Highest decision score\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_score_max gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_score_max %d\n", cacheStats.MaxScore)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_score_median Median decision score\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_score_median gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_score_median %d\n", cacheStats.MedianScore)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_score_bucket Cumulative score distribution\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_score_bucket gauge\n")
	for _, threshold := range scorer.ScoreBucketThresholds {
		count := cacheStats.ScoreBuckets[threshold]
		fmt.Fprintf(w, "crowdsec_sidecar_score_bucket{le=\"%d\"} %d\n", threshold, count)
	}

	// Recidivism stats
	fmt.Fprintf(w, "# HELP crowdsec_sidecar_recidivism_ips Unique IPs with recidivism bonus\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_recidivism_ips gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_recidivism_ips %d\n", cacheStats.RecidivismIPs)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_recidivism_boosts Total recidivism bonus points applied\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_recidivism_boosts gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_recidivism_boosts %d\n", cacheStats.RecidivismBoosts)

	// False-negative detection
	fmt.Fprintf(w, "# HELP crowdsec_sidecar_false_negatives_total IPs that were dropped but later attacked locally\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_false_negatives_total counter\n")
	fmt.Fprintf(w, "crowdsec_sidecar_false_negatives_total %d\n", h.falseNegativesTotal.Load())

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_false_negative_check_time Unix timestamp of last false-negative check\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_false_negative_check_time gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_false_negative_check_time %d\n", h.falseNegativeLastCheck.Load())

	// --- Stream capping metrics ---

	sm := h.streamTracker.GetMetrics()

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_stream_decisions_passed Total incremental CAPI+local decisions passed through\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_stream_decisions_passed counter\n")
	fmt.Fprintf(w, "crowdsec_sidecar_stream_decisions_passed %d\n", sm.DecisionsPassed)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_stream_decisions_dropped Total incremental CAPI decisions dropped by stream cap\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_stream_decisions_dropped counter\n")
	fmt.Fprintf(w, "crowdsec_sidecar_stream_decisions_dropped %d\n", sm.DecisionsDropped)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_stream_evictions Total CAPI decisions evicted to make room for newer ones\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_stream_evictions counter\n")
	fmt.Fprintf(w, "crowdsec_sidecar_stream_evictions %d\n", sm.Evictions)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_stream_full_syncs Total number of full syncs (tracker resets)\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_stream_full_syncs counter\n")
	fmt.Fprintf(w, "crowdsec_sidecar_stream_full_syncs %d\n", sm.FullSyncs)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_stream_last_full_sync Unix timestamp of last full sync\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_stream_last_full_sync gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_stream_last_full_sync %d\n", sm.LastFullSync)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_stream_capi_count Current number of CAPI decisions tracked since last full sync\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_stream_capi_count gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_stream_capi_count %d\n", sm.CAPICount)

	sm6 := h.streamTrackerV6.GetMetrics()
	fmt.Fprintf(w, "# HELP crowdsec_sidecar_claims Current observed decision claims\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_claims gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_claims %d\n", sm.Claims+sm6.Claims)
	fmt.Fprintf(w, "# HELP crowdsec_sidecar_desired Current desired enforced values\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_desired gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_desired %d\n", sm.Desired+sm6.Desired)
	fmt.Fprintf(w, "# HELP crowdsec_sidecar_pending Desired transitions not yet verified by read-back\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_pending gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_pending %d\n", sm.Pending+sm6.Pending)
	fmt.Fprintf(w, "# HELP crowdsec_sidecar_dropped_capacity Values recorded but not selected for capacity\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_dropped_capacity gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_dropped_capacity %d\n", sm.DroppedCapacity+sm6.DroppedCapacity)
	h.streamMu.Lock()
	gateStale := h.gateStale
	h.streamMu.Unlock()
	gateVal := 0
	if gateStale {
		gateVal = 1
	}
	fmt.Fprintf(w, "# HELP crowdsec_sidecar_reconcile_gate_stale 1 while a suspicious snapshot is held\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_reconcile_gate_stale gauge\n")
	fmt.Fprintf(w, "crowdsec_sidecar_reconcile_gate_stale %d\n", gateVal)

	fmt.Fprintf(w, "# HELP crowdsec_sidecar_stream_eviction_mode Current eviction mode (0=cap, 1=evict)\n")
	fmt.Fprintf(w, "# TYPE crowdsec_sidecar_stream_eviction_mode gauge\n")
	evictionModeVal := 0
	if sm.EvictionMode == "evict" {
		evictionModeVal = 1
	}
	fmt.Fprintf(w, "crowdsec_sidecar_stream_eviction_mode %d\n", evictionModeVal)

	// --- AbuseIPDB reporting metrics ---

	if h.abuseReporter.IsEnabled() {
		am := h.abuseReporter.GetMetrics()

		fmt.Fprintf(w, "# HELP abuseipdb_reports_total Total AbuseIPDB reports attempted\n")
		fmt.Fprintf(w, "# TYPE abuseipdb_reports_total counter\n")
		fmt.Fprintf(w, "abuseipdb_reports_total{status=\"success\"} %d\n", am.ReportsSuccess)
		fmt.Fprintf(w, "abuseipdb_reports_total{status=\"failed\"} %d\n", am.ReportsFailed)
		fmt.Fprintf(w, "abuseipdb_reports_total{status=\"skipped\"} %d\n", am.ReportsSkipped)

		fmt.Fprintf(w, "# HELP abuseipdb_reports_queued Total AbuseIPDB reports queued for sending\n")
		fmt.Fprintf(w, "# TYPE abuseipdb_reports_queued counter\n")
		fmt.Fprintf(w, "abuseipdb_reports_queued %d\n", am.ReportsTotal)
	}
}

// writeTopNMetric writes a Prometheus metric for the top N entries of a map,
// aggregating the rest under "other".
func (h *Handler) writeTopNMetric(w http.ResponseWriter, name, help, metricType string, data map[string]int, n int) {
	h.writeTopNLabeledMetric(w, name, help, metricType, "scenario", data, n)
}

// writeTopNLabeledMetric is writeTopNMetric with a configurable label name.
func (h *Handler) writeTopNLabeledMetric(w http.ResponseWriter, name, help, metricType, label string, data map[string]int, n int) {
	fmt.Fprintf(w, "# HELP %s %s\n", name, help)
	fmt.Fprintf(w, "# TYPE %s %s\n", name, metricType)

	if len(data) == 0 {
		return
	}

	// Sort by count descending
	type kv struct {
		key   string
		value int
	}
	sorted := make([]kv, 0, len(data))
	for k, v := range data {
		sorted = append(sorted, kv{k, v})
	}
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].value > sorted[j].value
	})

	// Emit top N
	otherCount := 0
	for i, entry := range sorted {
		if i < n {
			fmt.Fprintf(w, "%s{%s=%q} %d\n", name, label, entry.key, entry.value)
		} else {
			otherCount += entry.value
		}
	}

	// Emit "other" if there are overflow entries
	if otherCount > 0 {
		fmt.Fprintf(w, "%s{%s=\"other\"} %d\n", name, label, otherCount)
	}
}

// StartBackgroundChecks starts the false-negative checker and the ipset
// read-back loop, each independently gated by its own config.
func (h *Handler) StartBackgroundChecks(ctx context.Context) {
	bgCtx, cancel := context.WithCancel(ctx)
	h.bgCancel = cancel

	if h.cfg.Effectiveness.FalseNegativeCheck.Enabled {
		h.bgWg.Add(1)
		go h.falseNegativeChecker(bgCtx)
		h.logger.Info("false-negative checker started",
			"interval", h.cfg.Effectiveness.FalseNegativeCheck.Interval,
			"lookback", h.cfg.Effectiveness.FalseNegativeCheck.Lookback,
		)
	} else {
		h.logger.Info("false-negative checker disabled")
	}

	if h.cfg.ReadBack.Interval > 0 {
		h.bgWg.Add(1)
		go h.readBackLoop(bgCtx)
		h.logger.Info("ipset read-back loop started",
			"interval", h.cfg.ReadBack.Interval,
			"ipset_v4", h.cfg.ReadBack.IPSetV4,
			"ipset_v6", h.cfg.ReadBack.IPSetV6,
		)
	} else {
		h.logger.Info("ipset read-back loop disabled; verified state stays unknown")
	}
}

// readBackLoop periodically reads the managed ipsets and applies the
// result to the trackers, clearing pending transitions that actual
// membership confirms. An unreachable ipset (remote sidecar, missing
// binary or set) degrades to unknown: nothing is verified, enforcement
// is untouched, and the loop keeps trying.
func (h *Handler) readBackLoop(ctx context.Context) {
	defer h.bgWg.Done()
	h.runReadBackOnce(ctx)
	ticker := time.NewTicker(h.cfg.ReadBack.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			h.logger.Info("ipset read-back loop stopped")
			return
		case <-ticker.C:
			h.runReadBackOnce(ctx)
		}
	}
}

func (h *Handler) runReadBackOnce(ctx context.Context) {
	h.applyReadBack(ctx, h.cfg.ReadBack.IPSetV4, h.streamTracker, &h.readBackV4)
	h.applyReadBack(ctx, h.cfg.ReadBack.IPSetV6, h.streamTrackerV6, &h.readBackV6)
}

func (h *Handler) applyReadBack(ctx context.Context, name string, tr *tracker.StreamTracker, slot *readBackStatus) {
	if name == "" {
		return
	}
	readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	set := h.readIPSet(readCtx, name)
	status := readBackStatus{Set: name, Available: set.Available, CheckedAt: set.ReadAt, Entries: set.Entries, Error: set.Error}
	if set.Available {
		missing, foreign := tr.ApplyReadBack(set.Members)
		status.MissingCount = len(missing)
		status.ForeignCount = len(foreign)
	} else {
		// Do not keep reporting an older verification as current.
		tr.InvalidateReadBack()
		h.logger.Debug("ipset read-back unavailable; verified state unknown",
			"set", name, "error", set.Error)
	}
	h.readBackMu.Lock()
	*slot = status
	h.readBackMu.Unlock()
}

func (h *Handler) readBackStatuses() (v4, v6 readBackStatus) {
	h.readBackMu.RLock()
	defer h.readBackMu.RUnlock()
	return h.readBackV4, h.readBackV6
}

// StopBackgroundChecks stops background goroutines and waits for them to finish.
func (h *Handler) StopBackgroundChecks() {
	if h.bgCancel != nil {
		h.bgCancel()
	}
	h.bgWg.Wait()

	// Stop the AbuseIPDB reporter (drains pending reports).
	if h.abuseReporter != nil {
		h.abuseReporter.Stop()
	}
}

// falseNegativeChecker periodically checks for false negatives.
func (h *Handler) falseNegativeChecker(ctx context.Context) {
	defer h.bgWg.Done()

	interval := h.cfg.Effectiveness.FalseNegativeCheck.Interval
	if interval <= 0 {
		interval = 5 * time.Minute
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			h.logger.Info("false-negative checker stopped")
			return
		case <-ticker.C:
			h.runFalseNegativeCheck(ctx)
		}
	}
}

// runFalseNegativeCheck queries LAPI for recent local alerts and cross-references
// against dropped IPs. If a dropped IP later generated an alert, it's a false negative.
func (h *Handler) runFalseNegativeCheck(ctx context.Context) {
	// Get current dropped IPs
	h.droppedIPsMu.RLock()
	dropped := h.droppedIPs
	h.droppedIPsMu.RUnlock()

	if len(dropped) == 0 {
		h.falseNegativeLastCheck.Store(time.Now().Unix())
		h.logger.Debug("false-negative check: no dropped IPs to check")
		return
	}

	// Query LAPI for recent alerts
	lookback := h.cfg.Effectiveness.FalseNegativeCheck.Lookback
	if lookback <= 0 {
		lookback = 15 * time.Minute
	}

	params := url.Values{}
	params.Set("since", lookback.String())

	alerts, err := h.client.GetAlerts(ctx, params)
	if err != nil {
		h.logger.Warn("false-negative check: failed to fetch alerts", "error", err)
		return
	}

	// Cross-reference alert source IPs against dropped IPs
	fnCount := 0
	for _, alert := range alerts {
		ip := alert.Source.Value
		if ip == "" {
			ip = alert.Source.IP
		}
		if ip == "" {
			continue
		}
		if _, wasDropped := dropped[ip]; wasDropped {
			fnCount++
			h.logger.Warn("false-negative detected",
				"ip", ip,
				"scenario", alert.Scenario,
				"alert_id", alert.ID,
			)
		}
	}

	if fnCount > 0 {
		h.falseNegativesTotal.Add(int64(fnCount))
		h.logger.Warn("false-negative check: found false negatives",
			"count", fnCount,
			"total", h.falseNegativesTotal.Load(),
		)
	} else {
		h.logger.Debug("false-negative check clean",
			"alerts_checked", len(alerts),
			"dropped_ips", len(dropped),
		)
	}

	h.falseNegativeLastCheck.Store(time.Now().Unix())
}

// proxyPassthrough proxies requests directly to upstream without modification.
func (h *Handler) proxyPassthrough(w http.ResponseWriter, r *http.Request) {
	h.logger.Debug("proxying request to upstream", "path", r.URL.Path)

	req, err := http.NewRequestWithContext(r.Context(), r.Method, h.cfg.UpstreamLAPIURL+r.URL.RequestURI(), r.Body)
	if err != nil {
		http.Error(w, "failed to create upstream request", http.StatusInternalServerError)
		return
	}

	req.Header.Set("X-Api-Key", h.cfg.UpstreamLAPIKey)
	for key, values := range r.Header {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}

	resp, err := h.passthroughHTTP.Do(req)
	if err != nil {
		h.logger.Error("upstream request failed", "error", err)
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Copy headers
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}

	w.WriteHeader(resp.StatusCode)
	buf := make([]byte, 32*1024)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			w.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
}

// getCachedDecisions returns cached decisions if still valid.
func (h *Handler) getCachedDecisions() ([]lapi.Decision, scorer.Stats, bool) {
	h.cacheMu.RLock()
	cache := h.cache
	cacheTime := h.cacheTime
	cacheStats := h.cacheStats
	h.cacheMu.RUnlock()

	if cache != nil && time.Since(cacheTime) < h.cfg.CacheTTL {
		h.cacheMu.Lock()
		h.cacheHits++
		h.cacheMu.Unlock()
		return cache, cacheStats, true
	}

	return nil, scorer.Stats{}, false
}

// setCachedDecisions updates the cache and stores dropped IPs for false-negative checking.
func (h *Handler) setCachedDecisions(decisions []lapi.Decision, stats scorer.Stats) {
	h.cacheMu.Lock()
	h.cache = decisions
	h.cacheTime = time.Now()
	h.cacheStats = stats
	h.cacheMisses++
	h.cacheMu.Unlock()

	// Store dropped IPs for false-negative checking
	h.droppedIPsMu.Lock()
	h.droppedIPs = stats.DroppedIPs
	h.droppedIPsMu.Unlock()
}

// fetchAndScoreDecisions fetches from upstream, scores, and truncates.
func (h *Handler) fetchAndScoreDecisions(ctx context.Context, query map[string][]string, authoritative bool) ([]lapi.Decision, scorer.Stats, error) {
	start := time.Now()
	decisions, err := h.client.GetDecisions(ctx, query)
	if err != nil {
		return nil, scorer.Stats{}, err
	}

	h.metricsMu.Lock()
	h.upstreamLatency = time.Since(start)
	h.lastUpstreamCall = time.Now()
	h.metricsMu.Unlock()

	result, dropped, stats := h.scoreAndCapPerFamily(decisions)
	if !authoritative {
		// Filtered/diagnostic response: score and cap for the caller,
		// but touch no enforcement state, gate counts, or cache.
		return result, stats, nil
	}
	rawV4, rawV6 := SplitByFamily(decisions)
	h.streamMu.Lock()
	defer h.streamMu.Unlock()
	if h.streamSeen {
		// A stream consumer enforces what the stream delivered. This
		// response is never delivered to it, so it must not replace the
		// baseline or move the reconcile gate.
		return result, stats, nil
	}
	if !h.gateCheck(len(rawV4), len(rawV6)) {
		return nil, scorer.Stats{}, errGateHeld
	}
	syncV4, syncV6 := SplitByFamily(result)
	dropV4, dropV6 := SplitByFamily(dropped)
	h.streamTracker.ReplaceBaseline(syncV4, dropV4)
	h.streamTrackerV6.ReplaceBaseline(syncV6, dropV6)
	h.gateAccept(len(rawV4), len(rawV6), "decisions")
	return result, stats, nil
}
