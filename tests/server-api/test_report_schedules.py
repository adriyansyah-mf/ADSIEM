"""Report schedule timetables: the next run in the schedule's time zone and
the period each run reports on."""
from datetime import date, datetime, timezone

import pytest

from app.services.report_schedules import describe, next_run, period_for


def utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


def test_daily_runs_at_the_local_hour_today_or_tomorrow():
    # 07:00 in Jakarta is 00:00 UTC
    assert next_run("daily", 7, 0, 1, "Asia/Jakarta", utc(2026, 11, 28, 23, 0)) == utc(2026, 11, 29, 0, 0)
    assert next_run("daily", 7, 0, 1, "Asia/Jakarta", utc(2026, 11, 29, 0, 0)) == utc(2026, 11, 30, 0, 0)  # strictly after


def test_weekly_runs_on_the_weekday():
    # Sunday 29 Nov 2026; weekday 0 = Monday
    assert next_run("weekly", 8, 0, 1, "UTC", utc(2026, 11, 29, 12)) == utc(2026, 11, 30, 8)
    assert next_run("weekly", 8, 0, 1, "UTC", utc(2026, 11, 30, 9)) == utc(2026, 12, 7, 8)


def test_monthly_rolls_over_the_year():
    assert next_run("monthly", 6, 0, 1, "UTC", utc(2026, 12, 15)) == utc(2027, 1, 1, 6)
    assert next_run("monthly", 6, 0, 28, "UTC", utc(2026, 2, 3)) == utc(2026, 2, 28, 6)


def test_unknown_cadence_is_refused():
    with pytest.raises(ValueError):
        next_run("hourly", 1, 0, 1, "UTC", utc(2026, 1, 1))


@pytest.mark.parametrize(("cadence", "expected"), [
    ("daily", (date(2026, 11, 28), date(2026, 11, 28))),
    ("weekly", (date(2026, 11, 22), date(2026, 11, 28))),
    ("monthly", (date(2026, 10, 1), date(2026, 10, 31))),
])
def test_each_run_covers_the_period_just_ended(cadence, expected):
    assert period_for(cadence, utc(2026, 11, 29, 1), "UTC") == expected


def test_the_period_uses_the_local_date():
    # 18:00 UTC on 28 Nov is already 29 Nov in Jakarta
    assert period_for("daily", utc(2026, 11, 28, 18), "Asia/Jakarta") == (date(2026, 11, 28), date(2026, 11, 28))
    assert period_for("daily", utc(2026, 11, 28, 18), "UTC") == (date(2026, 11, 27), date(2026, 11, 27))


def test_describe_reads_like_a_sentence():
    assert describe("weekly", 7, 0, 1) == "Every Monday at 07:00, covering the 7 days before"
    assert describe("monthly", 6, 0, 3) == "On day 3 of each month at 06:00, covering the previous month"
