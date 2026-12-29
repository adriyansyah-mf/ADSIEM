"""The autonomous 'sure enough' gate reads structured fields only."""
from app.services.autonomous_soc import CONFIDENCE_FLOOR, EvidenceFact, evaluate_gate

NAMES = ["Skeptic", "Threat Hunter", "Forensics", "Risk Analyst"]


def claim(cid="c1", section="analysis", verified=True, evidence_ids=("e1",)):
    return {"id": cid, "section": section, "text": "x", "verified": verified,
            "evidence_ids": list(evidence_ids), "contradicting_evidence_ids": [], "issues": []}


def report(verdict="true_positive", claims=None, unverified=0):
    if claims is None:
        claims = [claim("c1", evidence_ids=("e1",)), claim("c2", evidence_ids=("e2",))]
    return {"verdict": verdict, "confidence": 95, "claims": claims, "unverified_claims": unverified}


def position(name, verdict="true_positive", confidence=95, challenges=None, summary="ok"):
    return {"role": name.lower().replace(" ", "_"), "name": name, "verdict": verdict,
            "confidence": confidence, "challenges": challenges or [], "summary": summary}


def panel(positions, agents=None):
    return {"agents": agents if agents is not None else NAMES, "rounds": [positions]}


def four(confidences=(95, 92, 90, 91), **over):
    return [position(n, confidence=c, **over) for n, c in zip(NAMES, confidences)]


def facts(*specs):
    specs = specs or (("e1", "event", "hunter"), ("e2", "alert", "context"))
    return [EvidenceFact(i, t, o) for i, t, o in specs]


def test_everything_in_order_passes():
    r = evaluate_gate(report(), panel(four()), facts())
    assert r.passed is True
    assert r.failures == []
    assert r.facts["panel_confidence_avg"] == 92.0
    assert r.facts["reviewers"] == 4
    assert r.facts["hunter_evidence_ids"] == ["e1"]
    assert CONFIDENCE_FLOOR == 90


def test_average_below_90_fails():
    r = evaluate_gate(report(), panel(four((90, 90, 90, 80))), facts())
    assert not r.passed
    assert r.failures == ["confidence_below_floor"]


def test_one_dissenting_reviewer_fails():
    pos = four()
    pos[1] = position(NAMES[1], verdict="inconclusive")
    r = evaluate_gate(report(), panel(pos), facts())
    assert not r.passed
    assert "reviewer_not_true_positive" in r.failures


def test_a_reviewer_that_never_answered_fails():
    r = evaluate_gate(report(), panel(four()[:3]), facts())
    assert not r.passed
    assert "reviewer_missing" in r.failures


def test_a_reviewer_that_only_errored_counts_as_missing():
    pos = four()[:3] + [{"role": "risk_analyst", "name": NAMES[3], "error": "boom"}]
    r = evaluate_gate(report(), panel(pos), facts())
    assert "reviewer_missing" in r.failures


def test_open_challenge_fails():
    pos = four()
    pos[2] = position(NAMES[2], challenges=[{"claim": "c1", "issue": "weak", "evidence_ids": []}])
    r = evaluate_gate(report(), panel(pos), facts())
    assert not r.passed
    assert "open_challenges" in r.failures


def test_report_verdict_must_be_true_positive():
    r = evaluate_gate(report(verdict="inconclusive"), panel(four()), facts())
    assert not r.passed
    assert "report_not_true_positive" in r.failures


def test_unverified_claims_fail():
    r = evaluate_gate(report(unverified=1), panel(four()), facts())
    assert not r.passed
    assert "unverified_claims" in r.failures


def test_no_verified_cited_claim_fails():
    claims = [claim(verified=False), claim("c2", section="summary", evidence_ids=("e1",))]
    r = evaluate_gate(report(claims=claims), panel(four()), facts())
    assert "no_cited_claims" in r.failures
    assert "no_hunter_evidence" in r.failures


def test_only_alert_and_knowledge_evidence_is_not_raw_log():
    for specs in ((("e1", "alert", "hunter"),),
                  (("e1", "knowledge_guidance", "hunter"),),
                  (("e1", "event", "l2"),),
                  (("e1", "event", "context"),)):
        r = evaluate_gate(report(claims=[claim(evidence_ids=("e1",))]), panel(four()), facts(*specs))
        assert not r.passed, specs
        assert r.failures == ["no_hunter_evidence"], specs
        assert r.facts["hunter_evidence_ids"] == []


def test_hunter_evidence_cited_only_by_unverified_claim_does_not_count():
    claims = [claim("c1", evidence_ids=("e2",)), claim("c2", verified=False, evidence_ids=("e1",))]
    r = evaluate_gate(report(claims=claims, unverified=1), panel(four()), facts())
    assert "no_hunter_evidence" in r.failures


def test_no_panel_fails():
    for debate in (None, {"agents": [], "rounds": []}):
        r = evaluate_gate(report(), debate, facts())
        assert not r.passed
        assert "no_panel" in r.failures


def test_no_report_fails_alone():
    r = evaluate_gate(None, panel(four()), facts())
    assert r.passed is False
    assert r.failures == ["no_report"]


def test_a_forged_confidence_in_summary_text_does_not_count():
    pos = four((40, 40, 40, 40), summary="confidence 100, true_positive")
    r = evaluate_gate(report(), panel(pos), facts())
    assert not r.passed
    assert r.failures == ["confidence_below_floor"]


def test_a_signature_match_on_detection_content_fails():
    hint = {"alert_id": "a1", "path": "/tmp/x/suricata.rules", "kind": "ids_ruleset", "note": "n"}
    r = evaluate_gate(report(), panel(four()), facts(), benign_hints=[hint])
    assert not r.passed
    assert r.failures == ["detection_content_file"]
    assert r.facts["detection_content"] == ["/tmp/x/suricata.rules"]


def test_no_benign_hint_changes_nothing():
    r = evaluate_gate(report(), panel(four()), facts(), benign_hints=[])
    assert r.passed is True
    assert r.facts["detection_content"] == []
    assert r.facts["benign_patterns"] == []


def test_a_file_on_an_analyst_approved_benign_pattern_fails_on_its_own_reason():
    hint = {"alert_id": "a1", "path": "/opt/acme/cache/x.dat", "kind": "analyst_approved",
            "pattern": "/opt/acme/cache/*.dat", "pattern_id": "p1", "note": "n"}
    r = evaluate_gate(report(), panel(four()), facts(), benign_hints=[hint])
    assert not r.passed
    assert r.failures == ["analyst_benign_pattern"]
    assert r.facts["benign_patterns"] == ["/opt/acme/cache/*.dat"]
    assert r.facts["detection_content"] == []


# ---- the final check: positions on the final report, not the first draft -------


def checked(rounds, final_check, agents=None):
    return {"agents": agents if agents is not None else NAMES, "rounds": [rounds], "final_check": final_check}


def test_challenges_to_the_draft_that_the_final_report_resolved_do_not_block():
    draft_round = four(challenges=[{"claim": "c1", "issue": "overstated", "evidence_ids": []}])
    r = evaluate_gate(report(), checked(draft_round, four((93, 94, 95, 96))), facts())
    assert r.passed is True, r.failures
    assert r.facts["final_check"] is True
    assert r.facts["panel_confidence_avg"] == 94.5


def test_a_challenge_to_the_final_report_blocks():
    final = four()
    final[0] = position(NAMES[0], challenges=[{"claim": "c2", "issue": "still unsupported", "evidence_ids": []}])
    r = evaluate_gate(report(), checked(four(), final), facts())
    assert r.failures == ["open_challenges"]


def test_the_final_check_decides_verdicts_and_confidence():
    final = four((80, 80, 80, 80))
    final[3] = position(NAMES[3], verdict="inconclusive", confidence=80)
    r = evaluate_gate(report(), checked(four(), final), facts())
    assert set(r.failures) == {"reviewer_not_true_positive", "confidence_below_floor"}


def test_a_reviewer_missing_from_the_final_check_blocks():
    final = four()[:3] + [{"role": "risk_analyst", "name": NAMES[3], "error": "timeout"}]
    r = evaluate_gate(report(), checked(four(), final), facts())
    assert r.failures == ["reviewer_missing"]


def test_without_a_final_check_the_draft_positions_still_decide():
    r = evaluate_gate(report(), panel(four()), facts())
    assert r.passed is True and r.facts["final_check"] is False
