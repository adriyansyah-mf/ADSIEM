# tests/worker/test_retention.py
"""The retention registry names real tables and columns (checked against the
server-api models, which own the schema), and never touches audit_logs or cases."""
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

from worker import maintenance  # noqa: E402

MODELS = (Path(__file__).parents[2] / "server-api/app/models/models.py").read_text(encoding="utf-8")
SQL_WORDS = {"AND", "OR", "NOT", "IN", "IS", "NULL", "SELECT", "DISTINCT", "ON", "FROM", "ORDER", "BY",
             "DESC", "WHERE", "EXISTS", "JOIN", "id", "cases", "status"}


def columns(table: str) -> set[str]:
    match = re.search(rf'__tablename__ = "{table}"\n(.*?)(?=\nclass |\Z)', MODELS.replace("\r\n", "\n"), re.S)
    assert match, f"{table} is not a table in server-api models"
    return set(re.findall(r"^\s+(\w+)\s+= Column\(", match.group(1), re.M))


def test_every_rule_names_existing_columns():
    for rule in maintenance.RETENTION:
        cols = columns(rule.table)
        words = set(re.findall(r"\b[a-z_]+\b", re.sub(r"'[^']*'|:\w+", "", rule.where))) - SQL_WORDS
        words.discard(rule.table)
        assert words <= cols, f"{rule.table}: unknown columns {words - cols}"


def test_audit_logs_and_cases_are_never_purged():
    tables = {r.table for r in maintenance.RETENTION}
    assert "audit_logs" not in tables
    assert "cases" not in tables


def test_every_rule_is_time_bounded():
    for rule in maintenance.RETENTION:
        assert ":cutoff" in rule.where, rule.table
        assert rule.setting.startswith("retention_") and rule.default.isdigit(), rule.table


def test_alerts_of_unfinished_cases_are_kept():
    assert "case_alerts" in maintenance.ALERT_WHERE
    assert "c.alert_id = alerts.id" in maintenance.ALERT_WHERE
    assert maintenance.CLOSED_CASE == "('resolved', 'closed')"
