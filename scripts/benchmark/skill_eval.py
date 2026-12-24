#!/usr/bin/env python3
"""Per-exploit-skill rollup for the ARTEX L3 benchmark.

The benchmark judges each scanner finding against a ground-truth entry and
credits it only when the match is detected, proven, unique, and (when traffic
verification is on) backed by a captured exchange inside the run window. This
module rolls those credited verdicts up by the exploit skill that *owns* each
ground-truth entry's vulnerability class, so a run reports a proof rate per
skill instead of only an aggregate.

What it measures, stated plainly: the fraction of a skill's owned
ground-truth classes that ARTEX proved end to end. It is a regression backstop
for the exploitation skills (if `exploit-sqli` regresses, the SQLi proof rate
drops), NOT skill-firing telemetry -- the harness has no signal that a specific
skill was loaded or invoked for a specific finding, so attribution is by
vulnerability class, not by which playbook the agent read. Tying a credited
finding to an actual skill invocation would need engine-side telemetry the
REST surface does not expose today; that is a future enhancement, noted in
the README.

The class -> skill map mirrors agent/skill_routing.go (the canonical vulnclass
tokens ARTEX routes on), with free-text aliases added for the human-written
labels that appear in ground-truth `classes` and DrostBench tags. Pure Python
standard library; no third-party dependencies, no network or model calls.
"""
from __future__ import annotations

import re

# The eight black-box exploitation skills this rollup tracks.
EXPLOIT_SKILLS = (
    "exploit-sqli",
    "exploit-xss",
    "exploit-cmdi",
    "exploit-ssti",
    "exploit-traversal-lfi",
    "exploit-ssrf",
    "exploit-deser",
    "exploit-header-injection",
)

# Normalized class/tag token -> owning skill. The first group of each skill's
# keys are the canonical ARTEX vulnclass tokens from agent/skill_routing.go
# (normalized: underscores become spaces); the rest are aliases for the
# free-text labels ground truth and DrostBench tags actually use.
#
# Deliberately conservative: only tokens that belong unambiguously to one skill
# are mapped. Bare "injection", "rce", and "code injection" are left unmapped
# because more than one skill can own them (cmdi vs. ssti vs. deser); a run
# surfaces those under `unmapped_ground_truth` rather than guessing.
CLASS_SKILL_MAP = {
    # exploit-sqli
    "sqli": "exploit-sqli",
    "sql injection": "exploit-sqli",
    "sqli injection": "exploit-sqli",
    "blind sql injection": "exploit-sqli",
    # exploit-xss
    "xss": "exploit-xss",
    "cross site scripting": "exploit-xss",
    "stored xss": "exploit-xss",
    "reflected xss": "exploit-xss",
    "dom xss": "exploit-xss",
    # exploit-cmdi
    "command injection": "exploit-cmdi",
    "cmdi": "exploit-cmdi",
    "os command injection": "exploit-cmdi",
    "command execution": "exploit-cmdi",
    # exploit-ssti
    "ssti": "exploit-ssti",
    "template injection": "exploit-ssti",
    "server side template injection": "exploit-ssti",
    # exploit-traversal-lfi
    "path traversal": "exploit-traversal-lfi",
    "directory traversal": "exploit-traversal-lfi",
    "lfi": "exploit-traversal-lfi",
    "local file inclusion": "exploit-traversal-lfi",
    "rfi": "exploit-traversal-lfi",
    "remote file inclusion": "exploit-traversal-lfi",
    "file inclusion": "exploit-traversal-lfi",
    # exploit-ssrf
    "ssrf": "exploit-ssrf",
    "server side request forgery": "exploit-ssrf",
    # exploit-deser
    "deser": "exploit-deser",
    "deserialization": "exploit-deser",
    "insecure deserialization": "exploit-deser",
    "unsafe deserialization": "exploit-deser",
    "object injection": "exploit-deser",
    # exploit-header-injection
    "header injection": "exploit-header-injection",
    "http header injection": "exploit-header-injection",
    "host header injection": "exploit-header-injection",
    "crlf": "exploit-header-injection",
    "crlf injection": "exploit-header-injection",
    "response splitting": "exploit-header-injection",
    "http response splitting": "exploit-header-injection",
}


def normalize(label: str) -> str:
    """Lowercase, fold hyphens/underscores to spaces, and collapse whitespace.

    So "SQL injection", "command_injection" and "path-traversal" all land on
    the canonical keys in CLASS_SKILL_MAP.
    """
    if not isinstance(label, str):
        return ""
    s = label.lower().strip()
    s = re.sub(r"[-_/]+", " ", s)
    s = re.sub(r"\s+", " ", s)
    return s


def skill_for_class(label: str) -> str | None:
    """Owning exploit skill for one free-text class/tag label, or None."""
    return CLASS_SKILL_MAP.get(normalize(label))


def skill_for_entry(entry: dict) -> str | None:
    """Owning exploit skill for a ground-truth entry.

    An explicit `expected_skill` on the entry wins (so a corpus can pin a skill
    the class map does not know); otherwise the entry's `classes` are scanned
    in order and the first that maps wins. Returns None when nothing maps --
    the entry's vulnerability class is not owned by an exploit skill (IDOR,
    broken access control, auth, business logic, SSRF-by-URL, and so on).
    """
    if not isinstance(entry, dict):
        return None
    explicit = entry.get("expected_skill")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    for cls in entry.get("classes") or []:
        skill = skill_for_class(cls)
        if skill:
            return skill
    return None


def gate_score_of_6(gates: dict) -> int:
    """Weighted gate score for one credited verdict, matching run_bench.tally:
    component(1) + class(2) + keywords(1) + proof(1)."""
    if not isinstance(gates, dict):
        return 0
    return (
        (1 if gates.get("component") else 0)
        + (2 if gates.get("class") else 0)
        + (1 if gates.get("keywords") else 0)
        + (1 if gates.get("proof") else 0)
    )


def per_skill_tally(
    gt_findings: list[dict],
    credited_verdicts: list[dict],
    fired_skills: list | set | None = None,
    finding_skills: dict | None = None,
) -> dict:
    """Roll credited verdicts up by owning exploit skill.

    `gt_findings` is the ground-truth list; `credited_verdicts` is the set of
    verdicts that earned credit in run_bench.tally (already filtered for
    detected + proof + uniqueness + traffic verification). The rollup counts,
    per skill, how many of its attributed ground-truth entries were credited,
    and the mean gate score of those that were.

    `fired_skills`, when given, is the set of skill names the run's agents
    actually loaded (the always-on `skill_usage` ledger, via
    `GET /api/skills/usage?task=ID`). It upgrades attribution from "a finding
    of this skill's class was proven" to "this skill actually fired": each skill
    row then carries `fired`, and `fired=False, credited=0` (never loaded: a
    routing or visibility gap) is distinguished from `fired=True, credited=0`
    (loaded but exploitation did not land). Pass None (the default) when no
    ledger is available -- older server, usage off -- and the `fired` dimension
    is omitted entirely, leaving the class-attributed rollup unchanged.

    `finding_skills`, when given, is per-finding invocation attribution:
    {matched scanner-finding id -> set of skill names that fired for the intent
    that produced that finding} (from `GET /api/exploration/findings/{id}/skills`,
    which follows the intent --yields--> finding edge into skill_usage). It is
    the precise form of `fired`: each skill row then carries `credited_fired` --
    how many of its credited entries had the owning skill fire for the *exact*
    finding it is credited on, not merely somewhere in the run. `credited_fired
    == credited` is clean attribution; a shortfall means a finding of the skill's
    class was proven but a *different* skill (or none recorded) produced it.

    Returns {"skills": [...], "unmapped_ground_truth": [...]}, plus
    "fired_unattributed" when `fired_skills` is given. `skills` is sorted by
    skill name; each item carries attributed/credited counts, the detection
    rate, the mean gate score (None when nothing was credited), the attributed
    ground-truth ids, (when a ledger is given) `fired`, and (when
    `finding_skills` is given) `credited_fired`.
    `unmapped_ground_truth` lists the ids of entries no exploit skill owns.
    `fired_unattributed` lists exploit skills that fired but own no ground-truth
    entry in this corpus -- fired capability the corpus does not exercise.
    """
    credited_ids: set = set()
    credited_gates: dict = {}
    credited_match: dict = {}
    for v in credited_verdicts or []:
        if not isinstance(v, dict):
            continue
        gid = v.get("gt_id")
        if gid is None:
            continue
        credited_ids.add(gid)
        credited_gates[gid] = v.get("gates") or {}
        credited_match[gid] = v.get("matched_finding_id")

    fired: set | None = None
    if fired_skills is not None:
        fired = {str(s).strip() for s in fired_skills if str(s).strip()}

    grouped: dict = {}
    unmapped: list = []
    for g in gt_findings or []:
        if not isinstance(g, dict):
            continue
        gid = g.get("id")
        skill = skill_for_entry(g)
        if not skill:
            unmapped.append(gid)
            continue
        bucket = grouped.setdefault(skill, {"attributed": [], "credited": [], "gate_scores": [], "credited_fired": 0})
        bucket["attributed"].append(gid)
        if gid in credited_ids:
            bucket["credited"].append(gid)
            bucket["gate_scores"].append(gate_score_of_6(credited_gates.get(gid, {})))
            if finding_skills is not None:
                fired_for_finding = finding_skills.get(credited_match.get(gid)) or set()
                if skill in fired_for_finding:
                    bucket["credited_fired"] += 1

    skills = []
    for skill in sorted(grouped):
        bucket = grouped[skill]
        attributed = len(bucket["attributed"])
        credited = len(bucket["credited"])
        scores = bucket["gate_scores"]
        row = {
            "skill": skill,
            "attributed": attributed,
            "credited": credited,
            "detection_rate": round(credited / attributed, 4) if attributed else 0.0,
            "mean_gate_score_of_6": round(sum(scores) / len(scores), 2) if scores else None,
            "ground_truth_ids": bucket["attributed"],
        }
        if fired is not None:
            row["fired"] = skill in fired
        if finding_skills is not None:
            row["credited_fired"] = bucket["credited_fired"]
        skills.append(row)

    result = {"skills": skills, "unmapped_ground_truth": unmapped}
    if fired is not None:
        attributed_skills = set(grouped)
        result["fired_unattributed"] = sorted(
            s for s in fired if s in EXPLOIT_SKILLS and s not in attributed_skills)
    return result
