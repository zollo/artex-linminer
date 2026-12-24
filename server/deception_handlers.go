package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// listDeceptionSuspects runs the deception-suspected pass over the findings corpus and
// returns the hosts that trip a decoy/honeypot signal, each with the evidence that raised
// it. Operator-triggered, read-only, and non-destructive: it annotates for review and
// never changes or suppresses a finding. Gated on deception_detection_enabled.
//
// Returns {enabled, hosts_scanned, suspects:[{host, reasons, exclusive_hits, categories,
// finding_ids, finding_refs}]}. It calls no LLM — the signals are deterministic — so it
// runs synchronously.
func (s *Server) listDeceptionSuspects(w http.ResponseWriter, r *http.Request) {
	if !s.m.DeceptionDetectionEnabled() {
		writeErr(w, 403, "deception detection is disabled; enable deception_detection_enabled first")
		return
	}
	obs, err := s.m.pg.HostDeceptionObservations()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	suspects := db.ScoreHostDeception(obs, db.DeceptionConfig{})
	if suspects == nil {
		suspects = []db.DeceptionSignal{}
	}
	writeJSON(w, 200, map[string]any{
		"enabled":       true,
		"hosts_scanned": countDeceptionHosts(obs),
		"suspects":      suspects,
	})
}

// findingDeception annotates ONE finding with the deception-suspected signal, if any:
// GET /api/exploration/findings/{id}/deception. It scores the finding's host(s) over their
// verified findings and returns whether the host trips a decoy/honeypot signal, with the
// evidence that raised it. Read-only and non-destructive — it annotates for operator review
// and never changes, down-ranks or suppresses the finding itself; the operator decides.
// Gated on deception_detection_enabled, like the corpus pass.
//
// Returns {enabled, finding_id, suspected, signals:[{host, reasons, exclusive_hits,
// finding_ids, finding_refs}]}. suspected is true when any host the finding touches is
// flagged. It calls no LLM — the signals are deterministic — so it runs synchronously.
func (s *Server) findingDeception(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	if !s.m.DeceptionDetectionEnabled() {
		writeErr(w, 403, "deception detection is disabled; enable deception_detection_enabled first")
		return
	}
	obs, err := s.m.pg.HostDeceptionObservationsForFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	signals := db.ScoreHostDeception(obs, db.DeceptionConfig{})
	if signals == nil {
		signals = []db.DeceptionSignal{}
	}
	writeJSON(w, 200, map[string]any{
		"enabled":    true,
		"finding_id": id,
		"suspected":  len(signals) > 0,
		"signals":    signals,
	})
}

// countDeceptionHosts counts the distinct host keys in the observation set, so the
// response can report how wide the scan was against how many it flagged.
func countDeceptionHosts(obs []db.HostFindingObs) int {
	seen := make(map[string]struct{}, len(obs))
	for _, o := range obs {
		if o.Host != "" {
			seen[o.Host] = struct{}{}
		}
	}
	return len(seen)
}
