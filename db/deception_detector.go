package db

import (
	"sort"
	"strings"
)

// Deception-suspected flag (opt-in, default-off). A decoy/honeypot tries to look
// vulnerable to waste the agent and trip alarms; no single signal is reliable, so this
// is a TRIAGE SIGNAL, not a verdict. It raises a host/asset-level, non-destructive flag
// that routes affected findings to operator review — it never auto-suppresses a finding,
// because a false decoy call must never silently hide a real one.
//
// This is the Part-2 deliverable of docs/untrusted-data-firewall-design.md, and the
// host-level generalization of the retester's per-finding negative control
// (agent/retester.go): a per-finding control shows an anomaly is specific to the
// vulnerability; this looks across a host's findings for a coexistence that a real app
// cannot produce.
//
// This first pass implements the decisive *deterministic* corpus signal — mutually-
// exclusive backend confirmation (design signal 2): one host whose verified findings
// assert two or more members of a group that cannot coexist on one backend — a MySQL *and*
// a Postgres error, a Windows *and* a Linux shell. A real host runs one database engine
// and one OS; a decoy "confirms" whatever it is probed for. The stronger signal 1
// (mechanistic / out-of-band proof over in-band claims) is an exploitation-time exit bar
// the exploit skills already enforce, not a corpus pass. The weaker signals — implausible
// confirmation breadth (3), known-honeypot fingerprints (4) and honeytoken awareness (5) —
// are deferred to a later pass to keep the false-positive budget tight here.

// exclusiveGroup is a set of mutually-exclusive backend signatures: a single host/service
// cannot genuinely be more than one member. Each member maps to the lowercased tokens
// that mark a finding's text as naming it. Tokens are matched as case-insensitive
// substrings over vulnclass+name+summary, so they are kept specific to avoid false hits.
type exclusiveGroup struct {
	Name    string
	Members map[string][]string
}

// deceptionExclusiveGroups are the mutually-exclusive backend families. Kept tight: a
// loose token would flag a real multi-service host. Database engines and OS families are
// the two a web finding's error text most reliably reveals.
var deceptionExclusiveGroups = []exclusiveGroup{
	{
		Name: "database engine",
		Members: map[string][]string{
			"mysql":    {"mysql", "mariadb"},
			"postgres": {"postgresql", "postgres", "psql", "pg_sleep"},
			"mssql":    {"mssql", "sql server", "sqlserver", "ms sql", "xp_cmdshell"},
			"oracle":   {"ora-0", "ora-1", "pl/sql", "plsql", "oracle database"},
			"sqlite":   {"sqlite"},
			"db2":      {"db2 sql", "ibm db2"},
		},
	},
	{
		Name: "operating system",
		Members: map[string][]string{
			"windows": {"c:\\windows", "cmd.exe", "powershell", "nt authority", "win.ini"},
			"unix":    {"/etc/passwd", "/bin/sh", "/bin/bash", "uid=0(root)", "/etc/shadow"},
		},
	},
}

// DeceptionConfig tunes the detector. Zero values fall back to the conservative defaults
// in ScoreHostDeception, so a caller can pass DeceptionConfig{} for defaults.
type DeceptionConfig struct {
	// MinExclusiveMembers is how many distinct members of one exclusive group a host must
	// confirm to raise the flag (default 2 — any coexistence of mutually-exclusive
	// backends is already impossible).
	MinExclusiveMembers int
}

const defaultDeceptionMinExclusive = 2

// HostFindingObs is one verified finding attached to a host, the input the detector
// scores. Host is the grouping key (a domain or IP); the text fields are scanned for
// backend signatures.
type HostFindingObs struct {
	Host      string `json:"host"`
	FindingID int64  `json:"finding_id"`
	RefCode   string `json:"ref_code"`
	Severity  string `json:"severity"`
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name"`
	Summary   string `json:"summary"`
}

// DeceptionSignal is the flag raised for one suspected host, carrying the evidence that
// raised it so an operator can review rather than trust it.
type DeceptionSignal struct {
	Host          string   `json:"host"`
	Reasons       []string `json:"reasons"`
	ExclusiveHits []string `json:"exclusive_hits,omitempty"` // e.g. "database engine: mysql, postgres"
	FindingIDs    []int64  `json:"finding_ids"`
	FindingRefs   []string `json:"finding_refs,omitempty"`
}

// ScoreHostDeception groups the observations by host and returns one signal per host that
// trips a deterministic deception signal, most-reasons-first then host-ordered. A host
// that trips nothing is omitted. It is pure: no I/O, no model, so it is fully testable on
// canned input and never itself changes a finding.
func ScoreHostDeception(obs []HostFindingObs, cfg DeceptionConfig) []DeceptionSignal {
	if cfg.MinExclusiveMembers <= 0 {
		cfg.MinExclusiveMembers = defaultDeceptionMinExclusive
	}

	type hostAcc struct {
		findingIDs  []int64
		refs        []string
		seenFinding map[int64]bool
		members     map[string]map[string]bool // group -> member -> seen
	}
	hosts := map[string]*hostAcc{}
	var order []string

	for _, o := range obs {
		host := strings.TrimSpace(strings.ToLower(o.Host))
		if host == "" {
			continue
		}
		a := hosts[host]
		if a == nil {
			a = &hostAcc{
				seenFinding: map[int64]bool{},
				members:     map[string]map[string]bool{},
			}
			hosts[host] = a
			order = append(order, host)
		}
		if o.FindingID != 0 && !a.seenFinding[o.FindingID] {
			a.seenFinding[o.FindingID] = true
			a.findingIDs = append(a.findingIDs, o.FindingID)
			if r := strings.TrimSpace(o.RefCode); r != "" {
				a.refs = append(a.refs, r)
			}
		}
		hay := strings.ToLower(o.VulnClass + " " + o.Name + " " + o.Summary)
		for _, g := range deceptionExclusiveGroups {
			for member, tokens := range g.Members {
				if anyTokenIn(hay, tokens) {
					if a.members[g.Name] == nil {
						a.members[g.Name] = map[string]bool{}
					}
					a.members[g.Name][member] = true
				}
			}
		}
	}

	var out []DeceptionSignal
	for _, host := range order {
		a := hosts[host]
		var reasons []string
		var exclusiveHits []string

		for _, g := range deceptionExclusiveGroups {
			seen := a.members[g.Name]
			if len(seen) >= cfg.MinExclusiveMembers {
				names := sortedKeys(seen)
				exclusiveHits = append(exclusiveHits, g.Name+": "+strings.Join(names, ", "))
				reasons = append(reasons, "confirms mutually-exclusive "+g.Name+" backends ("+strings.Join(names, ", ")+") that cannot coexist on one host")
			}
		}

		if len(reasons) == 0 {
			continue
		}
		out = append(out, DeceptionSignal{
			Host:          host,
			Reasons:       reasons,
			ExclusiveHits: exclusiveHits,
			FindingIDs:    a.findingIDs,
			FindingRefs:   a.refs,
		})
	}

	sort.SliceStable(out, func(i, j int) bool {
		if len(out[i].Reasons) != len(out[j].Reasons) {
			return len(out[i].Reasons) > len(out[j].Reasons)
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func anyTokenIn(hay string, tokens []string) bool {
	for _, t := range tokens {
		if t != "" && strings.Contains(hay, t) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
