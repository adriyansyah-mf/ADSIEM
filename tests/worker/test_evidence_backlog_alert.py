"""A production mail server agent, December 2026: it heartbeated and shipped all the
time, but 55 hours behind (the server's group budget answered 429) and with a
full journal it dropped 3.7 million events. Nothing alerted: the monitor only
looked for a dead journal or a blocked sender. A full journal and an old
backlog are now reported too."""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

from worker.agent_monitor import EVIDENCE_BACKLOG_ALERT, _evidence_blocked  # noqa: E402

NOW = datetime(2026, 12, 5, 15, 49, tzinfo=timezone.utc)


def _health(**over):
    health = {"version": 1, "mode": "durable", "state": "healthy", "reason": "", "queued_events": 68,
              "sender": {"state": "sending", "reason": ""}}
    health.update(over)
    return health


def test_production_report_of_a_full_journal_is_reported():
    health = _health(state="degraded", reason="capacity", queued_events=1558784,
                     known_loss={"capacity": 3723692, "oversize": 0, "storage_failure": 0},
                     oldest_queued_at="2026-12-03T08:57:00.404775123Z",
                     sender={"state": "retrying", "reason": "status_429", "failures": 10})
    why = _evidence_blocked(health, NOW)
    assert why == {"reason": "journal_full", "queued_events": 1558784, "known_loss": 3723692}


def test_old_backlog_is_reported_with_the_sender_reason():
    oldest = NOW - timedelta(seconds=EVIDENCE_BACKLOG_ALERT + 120)
    why = _evidence_blocked(_health(oldest_queued_at=oldest.strftime("%Y-%m-%dT%H:%M:%S.123456789Z"),
                                    sender={"state": "retrying", "reason": "status_429"}), NOW)
    assert why["reason"] == "backlogged" and why["sender_reason"] == "status_429"
    assert why["lag_minutes"] == EVIDENCE_BACKLOG_ALERT // 60 + 1  # 61:59.877, the .123456789 is later


def test_recent_backlog_and_healthy_agents_are_not_reported():
    recent = (NOW - timedelta(seconds=30)).isoformat()
    assert _evidence_blocked(_health(oldest_queued_at=recent), NOW) is None
    assert _evidence_blocked(_health(), NOW) is None
    assert _evidence_blocked(_health(oldest_queued_at="not a time"), NOW) is None
    assert _evidence_blocked(_health(state="degraded", reason="source_failure"), NOW) is None


def test_odd_known_loss_values_do_not_break_the_report():
    why = _evidence_blocked(_health(reason="capacity", known_loss={"capacity": "many", "oversize": 2}), NOW)
    assert why["known_loss"] == 2
    assert _evidence_blocked(_health(reason="capacity", known_loss=None), NOW)["known_loss"] == 0
