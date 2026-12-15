// Package ipset reads managed ipset membership for verification. It only
// reads; foreign members are reported by callers, never deleted here.
package ipset

import (
	"context"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/tracker"
)

// Set is one read-back snapshot of a managed ipset.
type Set struct {
	Name      string              `json:"name"`
	Members   map[string]struct{} `json:"-"`
	Entries   int                 `json:"entries"`
	MaxElem   int                 `json:"maxelem,omitempty"`
	ReadAt    time.Time           `json:"read_at"`
	Available bool                `json:"available"`
	Error     string              `json:"error,omitempty"`
}

// Parse parses `ipset list <name>` output (header plus Members section).
// Member lines may carry a timeout suffix. Maxelem is read from both the
// legacy "Maxelem:" line and the ipset 7.x inline Header form.
func Parse(name, output string, readAt time.Time) Set {
	set := Set{Name: name, Members: make(map[string]struct{}), ReadAt: readAt, Available: true}
	inMembers := false
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Members:"):
			inMembers = true
		case strings.HasPrefix(trimmed, "Maxelem:"):
			if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(trimmed, "Maxelem:"))); err == nil {
				set.MaxElem = n
			}
		case strings.HasPrefix(trimmed, "Header:"):
			fields := strings.Fields(trimmed)
			for i, f := range fields {
				if f == "maxelem" && i+1 < len(fields) {
					if n, err := strconv.Atoi(fields[i+1]); err == nil {
						set.MaxElem = n
					}
				}
			}
		case inMembers && trimmed != "":
			member := strings.Fields(trimmed)[0]
			set.Members[tracker.CanonicalValue(member)] = struct{}{}
		}
	}
	set.Entries = len(set.Members)
	return set
}

// Read runs `ipset list <name>` and parses membership. A missing binary or
// set is reported as unavailable, not as an empty set: unknown is not zero.
func Read(ctx context.Context, name string) Set {
	now := time.Now()
	out, err := exec.CommandContext(ctx, "ipset", "list", name).Output()
	if err != nil {
		return Set{Name: name, Members: map[string]struct{}{}, ReadAt: now, Error: err.Error()}
	}
	return Parse(name, string(out), now)
}

// Divergence compares desired values against actual membership.
type Divergence struct {
	MissingDesired []string `json:"missing_desired,omitempty"`
	Foreign        []string `json:"foreign,omitempty"`
	MissingCount   int      `json:"missing_count"`
	ForeignCount   int      `json:"foreign_count"`
}

// Compare returns desired-but-absent and present-but-not-desired values.
// Foreign members may be manual entries, hidden local bans, or stale
// evicted entries; they are reported, never adopted or deleted.
func Compare(desired []string, set Set) Divergence {
	desiredSet := make(map[string]struct{}, len(desired))
	var div Divergence
	for _, v := range desired {
		cv := tracker.CanonicalValue(v)
		desiredSet[cv] = struct{}{}
		if _, ok := set.Members[cv]; !ok {
			div.MissingDesired = append(div.MissingDesired, cv)
		}
	}
	for v := range set.Members {
		if _, ok := desiredSet[v]; !ok {
			div.Foreign = append(div.Foreign, v)
		}
	}
	sort.Strings(div.MissingDesired)
	sort.Strings(div.Foreign)
	div.MissingCount = len(div.MissingDesired)
	div.ForeignCount = len(div.Foreign)
	return div
}

// Contains reports exact or covering-CIDR membership for a value.
func Contains(set Set, value string) (present bool, covering string) {
	cv := tracker.CanonicalValue(value)
	if _, ok := set.Members[cv]; ok {
		return true, cv
	}
	for member := range set.Members {
		if strings.Contains(member, "/") && cidrContains(member, cv) {
			return true, member
		}
	}
	return false, ""
}

func cidrContains(cidr, value string) bool {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Split(value, "/")[0])
	return ip != nil && ipNet.Contains(ip)
}
