"""Shift roster rules (worker/shifts.py): who is on shift at a wall-clock time."""
from datetime import date, datetime, time, timezone
from uuid import uuid4

from worker import shifts
from worker.shifts import Entry, Roster, Shift

DAY = Shift(uuid4(), "day", time(7), time(15))
EVENING = Shift(uuid4(), "evening", time(15), time(23))
NIGHT = Shift(uuid4(), "night", time(23), time(7))  # runs past midnight
ANA, BUDI, CITRA = uuid4(), uuid4(), uuid4()

MONDAY = date(2026, 11, 30)  # a Monday
assert MONDAY.weekday() == 0


def roster(*entries: Entry) -> Roster:
    return Roster("Asia/Jakarta", [DAY, EVENING, NIGHT], list(entries))


def at(day: date, hour: int, minute: int = 0) -> datetime:
    return datetime(day.year, day.month, day.day, hour, minute)


def test_empty_roster_is_inactive_and_puts_nobody_on_shift():
    r = roster()
    assert not r.active
    assert shifts.on_shift(r, at(MONDAY, 10)) == set()


def test_weekly_shift_covers_its_hours_only():
    r = roster(Entry(ANA, DAY.id, weekday=0))
    assert shifts.on_shift(r, at(MONDAY, 7)) == {ANA}      # start is included
    assert shifts.on_shift(r, at(MONDAY, 14, 59)) == {ANA}
    assert shifts.on_shift(r, at(MONDAY, 15)) == set()     # end is not
    assert shifts.on_shift(r, at(MONDAY, 6, 59)) == set()
    assert shifts.on_shift(r, at(date(2026, 12, 1), 10)) == set()  # Tuesday: not rostered


def test_overnight_shift_belongs_to_the_day_it_started():
    r = roster(Entry(BUDI, NIGHT.id, weekday=0))
    assert shifts.on_shift(r, at(MONDAY, 23, 30)) == {BUDI}
    assert shifts.on_shift(r, at(date(2026, 12, 1), 2)) == {BUDI}   # Tuesday 02:00, still Monday's night
    assert shifts.on_shift(r, at(date(2026, 12, 1), 7)) == set()
    assert shifts.on_shift(r, at(MONDAY, 2)) == set()               # Monday 02:00 is Sunday's night


def test_a_dated_row_replaces_the_weekly_shift_that_day():
    cuti = Entry(ANA, None, on_date=MONDAY)
    swap = Entry(ANA, EVENING.id, on_date=MONDAY)
    weekly = Entry(ANA, DAY.id, weekday=0)
    assert shifts.on_shift(roster(weekly, cuti), at(MONDAY, 10)) == set()          # day off
    assert shifts.on_shift(roster(weekly, swap), at(MONDAY, 10)) == set()          # swapped to evening
    assert shifts.on_shift(roster(weekly, swap), at(MONDAY, 16)) == {ANA}
    nxt = date(2026, 12, 7)  # the next Monday is back to normal
    assert shifts.on_shift(roster(weekly, cuti), at(nxt, 10)) == {ANA}


def test_a_day_off_does_not_cut_an_overnight_shift_that_began_the_day_before():
    sunday = date(2026, 11, 29)
    r = roster(Entry(BUDI, NIGHT.id, weekday=6), Entry(BUDI, None, on_date=MONDAY))
    assert shifts.on_shift(r, at(MONDAY, 3)) == {BUDI}   # Sunday's night, ends 07:00
    assert shifts.on_shift(r, at(sunday, 23, 30)) == {BUDI}


def test_rostered_but_not_now_is_off_shift_and_unrostered_users_are_absent():
    r = roster(Entry(ANA, DAY.id, weekday=0), Entry(CITRA, EVENING.id, weekday=0))
    assert shifts.on_shift(r, at(MONDAY, 16)) == {CITRA}
    assert BUDI not in shifts.on_shift(r, at(MONDAY, 10))


def test_next_start_finds_the_next_shift_even_across_days():
    r = roster(Entry(ANA, DAY.id, weekday=0), Entry(ANA, DAY.id, weekday=2))
    shift, when = shifts.next_start(r, ANA, at(MONDAY, 9))
    assert shift is DAY and when == at(date(2026, 12, 2), 7)
    assert shifts.next_start(r, BUDI, at(MONDAY, 9)) is None


def test_local_now_converts_from_utc():
    utc = datetime(2026, 11, 30, 20, 0, tzinfo=timezone.utc)
    assert shifts.local_now("Asia/Jakarta", utc) == datetime(2026, 12, 1, 3, 0)
    assert shifts.local_now("Asia/Makassar", utc) == datetime(2026, 12, 1, 4, 0)


def test_timezone_validation():
    assert shifts.valid_timezone("Asia/Jakarta") and shifts.valid_timezone("UTC")
    assert not shifts.valid_timezone("Mars/Olympus")
