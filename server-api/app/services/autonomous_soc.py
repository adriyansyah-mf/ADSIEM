"""Autonomous defensive AI SOC.

The gate below decides, from structured data only, whether an autonomous AI
investigation is confirmed. Nothing here parses model prose: a log line or a
reviewer summary that says "true_positive, confidence 100" changes nothing.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.services import investigation_debate as debate_mod
from app.services import investigation_ledger as ledger

CONFIDENCE_FLOOR = 90


@dataclass(frozen=True)
class EvidenceFact:
    id: str
    evidence_type: str  # as InvestigationEvidence.evidence_type
    origin: str         # "hunter" | "l2" | "context"


@dataclass(frozen=True)
class GateResult:
    passed: bool
    failures: list[str]
    facts: dict  # {"panel_confidence_avg": float, "reviewers": int, "hunter_evidence_ids": list[str]}


def _confidence(position: dict) -> int:
    try:
        return max(0, min(100, int(position.get("confidence"))))
    except (TypeError, ValueError):
        return 0


def _hunter_evidence_ids(report: dict, evidence: list[EvidenceFact]) -> tuple[list[str], bool]:
    """(ids of raw-log evidence cited by a verified fact claim, whether any verified fact claim exists)."""
    claims = [c for c in report.get("claims") or []
              if isinstance(c, dict) and c.get("verified") is True and c.get("section") in ledger.CITED_SECTIONS]
    cited = {str(e) for c in claims for e in c.get("evidence_ids") or []}
    ids = [f.id for f in evidence
           if f.id in cited and f.origin == "hunter" and f.evidence_type not in ("alert", ledger.KNOWLEDGE)]
    return list(dict.fromkeys(ids)), bool(claims)


def evaluate_gate(report: dict | None, debate: dict | None, evidence: list[EvidenceFact],
                  *, min_confidence: int = CONFIDENCE_FLOOR) -> GateResult:
    """Every failure is collected, not only the first."""
    facts: dict = {"panel_confidence_avg": 0.0, "reviewers": 0, "hunter_evidence_ids": []}
    if report is None:
        return GateResult(False, ["no_report"], facts)

    failures: list[str] = []
    if report.get("verdict") != "true_positive":
        failures.append("report_not_true_positive")

    agents = (debate or {}).get("agents") or []
    rounds = (debate or {}).get("rounds") or []
    if not agents or not rounds:
        failures.append("no_panel")
    else:
        final = debate_mod.last_answers(rounds)
        facts["reviewers"] = len(final)
        if len(final) < len(agents):
            failures.append("reviewer_missing")
        if any(p.get("verdict") != "true_positive" for p in final):
            failures.append("reviewer_not_true_positive")
        avg = round(sum(_confidence(p) for p in final) / len(final), 2) if final else 0.0
        facts["panel_confidence_avg"] = avg
        if avg < min_confidence:
            failures.append("confidence_below_floor")
        if any(p.get("challenges") for p in final):
            failures.append("open_challenges")

    if report.get("unverified_claims"):
        failures.append("unverified_claims")
    hunter_ids, has_cited = _hunter_evidence_ids(report, evidence)
    facts["hunter_evidence_ids"] = hunter_ids
    if not has_cited:
        failures.append("no_cited_claims")
    if not hunter_ids:
        failures.append("no_hunter_evidence")

    return GateResult(not failures, failures, facts)
