package db

// deceptionObsPoolMax caps how many (finding, host) rows the detector gathers. A finding
// linked to several assets yields one row per host; the detector dedupes a finding within
// a host. Kept generous so a large corpus is still covered, bounded so an unbounded scan
// can't blow up the allocation.
const deceptionObsPoolMax = 20000

// deceptionHostExpr is the host key for a finding's asset: domain, else IP, else root
// domain, lowercased; empty when the asset carries none. Shared so the corpus pass and the
// per-finding pass group by exactly the same key.
const deceptionHostExpr = `lower(COALESCE(NULLIF(a.domain, ''), NULLIF(a.ip, ''), NULLIF(a.root_domain, ''), ''))`

// deceptionObsSelect projects one HostFindingObs row and joins a finding to each host it
// touches. Shared projection + join so the corpus and per-finding queries never drift.
const deceptionObsSelect = `
SELECT f.id, COALESCE(f.ref_code, ''), COALESCE(f.severity, ''), COALESCE(f.vulnclass, ''),
       COALESCE(f.name, ''), COALESCE(f.summary, ''),
       ` + deceptionHostExpr + ` AS host
FROM findings f
JOIN LATERAL jsonb_array_elements_text(COALESCE(f.asset_ids, '[]'::jsonb)) aid ON true
JOIN assets a ON a.id = aid::bigint`

// deceptionObsFilter keeps only verified, still-open findings on a resolvable host. Only
// verified findings count: an unverified claim is exactly what a decoy produces, so scoring
// those would make every decoy look like one by construction.
const deceptionObsFilter = `f.verification_status = 'verified'
  AND COALESCE(f.status, 'pending') NOT IN ('resolved', 'fixed', 'false_positive', 'ignored', 'duplicate', 'risk_accepted')
  AND ` + deceptionHostExpr + ` <> ''`

// scanDeceptionObs reads HostFindingObs rows from a query that uses deceptionObsSelect's
// column order.
func scanDeceptionObs(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]HostFindingObs, error) {
	var out []HostFindingObs
	for rows.Next() {
		var o HostFindingObs
		if err := rows.Scan(&o.FindingID, &o.RefCode, &o.Severity, &o.VulnClass, &o.Name, &o.Summary, &o.Host); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// HostDeceptionObservations returns the verified, open findings joined to each host they
// touch, for the deception detector to score. The host key is the finding's asset's
// domain, else its IP, else its root domain; assets with none of those are skipped. A
// finding on several hosts appears under each. Capped at deceptionObsPoolMax rows.
func (d *DB) HostDeceptionObservations() ([]HostFindingObs, error) {
	q := deceptionObsSelect + `
WHERE ` + deceptionObsFilter + `
ORDER BY host, f.id
LIMIT $1`
	rows, err := d.Query(q, deceptionObsPoolMax)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDeceptionObs(rows)
}

// HostDeceptionObservationsForFinding returns the observation set the detector needs to
// decide whether findingID sits on a deception-suspected host: every verified, open finding
// on any host that findingID touches — not just findingID itself, since the signal is a
// coexistence ACROSS a host's findings. Scoped to that finding's hosts, so it reads a
// bounded slice of the corpus rather than scanning all of it. Empty when the finding has no
// resolvable host or no verified findings share it.
func (d *DB) HostDeceptionObservationsForFinding(findingID int64) ([]HostFindingObs, error) {
	q := `
WITH target_hosts AS (
  SELECT DISTINCT ` + deceptionHostExpr + ` AS host
  FROM findings f
  JOIN LATERAL jsonb_array_elements_text(COALESCE(f.asset_ids, '[]'::jsonb)) aid ON true
  JOIN assets a ON a.id = aid::bigint
  WHERE f.id = $1 AND ` + deceptionHostExpr + ` <> ''
)` + deceptionObsSelect + `
WHERE ` + deceptionObsFilter + `
  AND ` + deceptionHostExpr + ` IN (SELECT host FROM target_hosts)
ORDER BY host, f.id
LIMIT $2`
	rows, err := d.Query(q, findingID, deceptionObsPoolMax)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDeceptionObs(rows)
}
