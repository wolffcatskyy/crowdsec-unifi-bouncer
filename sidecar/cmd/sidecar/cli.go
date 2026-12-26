package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/config"
	"github.com/wolffcatskyy/crowdsec-unifi-bouncer/sidecar/internal/ipset"
)

// Operator CLI: status / status ip / why, each with --json.
//
// The daemon and the ipset usually live on different machines: the sidecar
// knows desired state, the gateway knows actual membership. This CLI merges
// both, labels each source, and reports unknown as unknown. It never calls
// the decision stream endpoint, which would steal deltas from the bouncer.
//
// Exit codes: 0 healthy, 2 diverged or gate-held, 3 unknown/unreachable,
// 64 usage.

type cliOptions struct {
	jsonOut bool
	url     string
	config  string
	ipsetV4 string
	ipsetV6 string
	noIPSet bool
}

func parseCLIOptions(args []string) (cliOptions, []string, error) {
	opts := cliOptions{ipsetV4: "crowdsec-blacklists", ipsetV6: "crowdsec6-blacklists"}
	fs := flag.NewFlagSet("sidecar", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&opts.jsonOut, "json", false, "machine-readable output")
	fs.StringVar(&opts.url, "url", "", "sidecar base URL")
	fs.StringVar(&opts.config, "config", "config.yaml", "config path for deriving the sidecar URL")
	fs.StringVar(&opts.ipsetV4, "ipset", opts.ipsetV4, "IPv4 managed ipset name")
	fs.StringVar(&opts.ipsetV6, "ipset6", opts.ipsetV6, "IPv6 managed ipset name")
	fs.BoolVar(&opts.noIPSet, "no-ipset", false, "skip local ipset read-back")
	// Flags may follow the value argument; parse repeatedly.
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			return opts, nil, err
		}
		rest = fs.Args()
		if len(rest) == 0 || !strings.HasPrefix(rest[0], "-") {
			break
		}
	}
	return opts, rest, nil
}

func (o cliOptions) baseURL() string {
	if o.url != "" {
		return strings.TrimSuffix(o.url, "/")
	}
	if cfg, err := config.Load(o.config); err == nil {
		host, port, err := net.SplitHostPort(cfg.ListenAddr)
		if err == nil {
			if host == "" || host == "0.0.0.0" || host == "::" {
				host = "127.0.0.1"
			}
			return "http://" + net.JoinHostPort(host, port)
		}
	}
	return "http://127.0.0.1:8084"
}

func (o cliOptions) get(path string) (json.RawMessage, error) {
	req, err := http.NewRequest(http.MethodGet, o.baseURL()+path, nil)
	if err != nil {
		return nil, err
	}
	if token := os.Getenv("SIDECAR_STATUS_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

type daemonStatus struct {
	SchemaVersion int `json:"schema_version"`
	Gate          struct {
		Stale  bool   `json:"stale"`
		Reason string `json:"reason"`
	} `json:"gate"`
	IPv4 struct {
		DesiredValues []string `json:"desired_values"`
		Metrics       struct {
			Desired         int `json:"desired"`
			Pending         int `json:"pending"`
			DroppedCapacity int `json:"dropped_capacity"`
			Claims          int `json:"claims"`
		} `json:"metrics"`
	} `json:"ipv4"`
	IPv6 struct {
		DesiredValues []string `json:"desired_values"`
		Metrics       struct {
			Desired         int `json:"desired"`
			Pending         int `json:"pending"`
			DroppedCapacity int `json:"dropped_capacity"`
			Claims          int `json:"claims"`
		} `json:"metrics"`
	} `json:"ipv6"`
}

type familyVerification struct {
	Set        ipset.Set        `json:"set"`
	Divergence ipset.Divergence `json:"divergence"`
}

func runStatus(args []string) int {
	opts, rest, err := parseCLIOptions(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "usage: status [--json] [--url URL] [--ipset NAME] [--ipset6 NAME] [--no-ipset]\n")
		return 64
	}
	if len(rest) > 0 && rest[0] == "ip" {
		if len(rest) != 2 {
			fmt.Fprintf(os.Stderr, "usage: status ip <value> [--json]\n")
			return 64
		}
		return runWhy(opts, rest[1])
	}
	if len(rest) != 0 {
		fmt.Fprintf(os.Stderr, "usage: status [--json]\n")
		return 64
	}

	raw, err := opts.get("/sidecar/status")
	if err != nil {
		return cliUnknown(opts, err)
	}
	var daemon daemonStatus
	if err := json.Unmarshal(raw, &daemon); err != nil {
		return cliUnknown(opts, err)
	}

	ctx := context.Background()
	verifications := map[string]familyVerification{}
	diverged := daemon.Gate.Stale
	unknown := false
	if !opts.noIPSet {
		for family, spec := range map[string]struct {
			setName string
			desired []string
		}{
			"ipv4": {opts.ipsetV4, daemon.IPv4.DesiredValues},
			"ipv6": {opts.ipsetV6, daemon.IPv6.DesiredValues},
		} {
			set := ipset.Read(ctx, spec.setName)
			fv := familyVerification{Set: set}
			if set.Available {
				fv.Divergence = ipset.Compare(spec.desired, set)
				if fv.Divergence.MissingCount > 0 || fv.Divergence.ForeignCount > 0 {
					diverged = true
				}
			} else if len(spec.desired) > 0 {
				unknown = true
			}
			verifications[family] = fv
		}
	}

	if opts.jsonOut {
		out := map[string]interface{}{
			"schema_version": 1,
			"daemon":         json.RawMessage(raw),
			"verification":   verifications,
			"diverged":       diverged,
			"unknown":        unknown,
		}
		json.NewEncoder(os.Stdout).Encode(out)
	} else {
		fmt.Printf("gate_stale=%v desired_v4=%d desired_v6=%d pending=%d dropped_capacity=%d claims=%d\n",
			daemon.Gate.Stale, daemon.IPv4.Metrics.Desired, daemon.IPv6.Metrics.Desired,
			daemon.IPv4.Metrics.Pending+daemon.IPv6.Metrics.Pending,
			daemon.IPv4.Metrics.DroppedCapacity+daemon.IPv6.Metrics.DroppedCapacity,
			daemon.IPv4.Metrics.Claims+daemon.IPv6.Metrics.Claims)
		for family, fv := range verifications {
			if !fv.Set.Available {
				fmt.Printf("%s ipset %s: unknown (%s)\n", family, fv.Set.Name, fv.Set.Error)
				continue
			}
			fmt.Printf("%s ipset %s: entries=%d maxelem=%d missing_desired=%d foreign=%d\n",
				family, fv.Set.Name, fv.Set.Entries, fv.Set.MaxElem,
				fv.Divergence.MissingCount, fv.Divergence.ForeignCount)
		}
	}
	if diverged {
		return 2
	}
	if unknown {
		return 3
	}
	return 0
}

func runWhy(opts cliOptions, value string) int {
	raw, err := opts.get("/sidecar/why?value=" + url.QueryEscape(value))
	if err != nil {
		return cliUnknown(opts, err)
	}
	var why struct {
		Known   bool `json:"known"`
		Desired struct {
			Selected bool   `json:"selected"`
			Reason   string `json:"reason"`
		} `json:"desired"`
		Applied struct {
			Pending bool `json:"pending"`
		} `json:"applied"`
		GateStale bool `json:"gate_stale"`
	}
	if err := json.Unmarshal(raw, &why); err != nil {
		return cliUnknown(opts, err)
	}

	verified := map[string]interface{}{"state": "unknown"}
	unknown := false
	if !opts.noIPSet {
		setName := opts.ipsetV4
		if strings.Contains(value, ":") {
			setName = opts.ipsetV6
		}
		set := ipset.Read(context.Background(), setName)
		if set.Available {
			present, covering := ipset.Contains(set, value)
			verified = map[string]interface{}{
				"state": "read_back", "present": present, "covering": covering,
				"set": set.Name, "read_at": set.ReadAt,
			}
			if why.Desired.Selected && !present {
				// Divergence is reported via exit code below.
				verified["diverged"] = true
			}
		} else {
			verified["error"] = set.Error
			unknown = true
		}
	}

	if opts.jsonOut {
		out := map[string]interface{}{
			"schema_version": 1,
			"daemon":         json.RawMessage(raw),
			"verified":       verified,
		}
		json.NewEncoder(os.Stdout).Encode(out)
	} else {
		fmt.Printf("%s known=%v desired=%v reason=%s pending=%v verified=%v gate_stale=%v\n",
			value, why.Known, why.Desired.Selected, why.Desired.Reason,
			why.Applied.Pending, verified["state"], why.GateStale)
		if present, ok := verified["present"]; ok {
			fmt.Printf("ipset_present=%v covering=%v\n", present, verified["covering"])
		}
	}
	if why.GateStale {
		return 2
	}
	if diverged, _ := verified["diverged"].(bool); diverged {
		return 2
	}
	if unknown {
		return 3
	}
	return 0
}

func cliUnknown(opts cliOptions, err error) int {
	if opts.jsonOut {
		json.NewEncoder(os.Stdout).Encode(map[string]interface{}{
			"schema_version": 1,
			"unknown":        true,
			"error":          err.Error(),
		})
	} else {
		fmt.Fprintf(os.Stderr, "unknown: %v\n", err)
	}
	return 3
}

// runCLI dispatches operator subcommands. It returns -1 when args are not a
// CLI subcommand and the daemon should start instead.
func runCLI(args []string) int {
	if len(args) == 0 {
		return -1
	}
	switch args[0] {
	case "status":
		return runStatus(args[1:])
	case "why":
		opts, rest, err := parseCLIOptions(args[1:])
		if err != nil || len(rest) != 1 {
			fmt.Fprintf(os.Stderr, "usage: why <value> [--json]\n")
			return 64
		}
		return runWhy(opts, rest[0])
	default:
		return -1
	}
}
