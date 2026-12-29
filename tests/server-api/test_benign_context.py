"""Benign context the code works out before a model reads the case
(services/benign_context.py): a signature match on a file that is itself
detection content (IDS rules, YARA rules, AV signatures) is flagged."""
import asyncio
import uuid
from types import SimpleNamespace

import pytest

from app.services import benign_context as bc

_LOOP = asyncio.new_event_loop()


@pytest.mark.parametrize("path, kind", [
    ("/tmp/tmpqcpgt83vsuricata-update/backup/suricata.rules", "ids_ruleset"),
    ("/var/lib/suricata/rules/suricata.rules", "ids_ruleset"),
    ("/etc/snort/rules/local.rules", "ids_ruleset"),
    ("/var/lib/suricata/update/cache/emerging.rules.tar.gz", "ids_ruleset"),
    ("/opt/hunt/webshells.yar", "yara_rules"),
    ("C:\\Tools\\signature-base\\yara\\apt_x.YARA", "yara_rules"),
    ("/var/lib/clamav/main.cvd", "av_signatures"),
    ("/var/lib/clamav/tmp.1234/daily.ldb", "av_signatures"),
    ("C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\{AB12}\\mpavbase.vdm", "av_signatures"),
    ("/var/ossec/ruleset/rules/0010-rules_config.xml", "hids_ruleset"),
    ("/var/ossec/etc/rules/local_rules.xml", "hids_ruleset"),
    ("/opt/sigma/rules/windows/proc_creation_win_susp.yml", "sigma_rules"),
])
def test_detection_content_is_recognised(path, kind):
    assert bc.detection_content_kind(path) == kind


@pytest.mark.parametrize("path", [
    "/var/www/html/shell.jsp",
    "/opt/zimbra/jetty/webapps/zimbra/public/x.jsp",
    "/home/u/rules.txt",
    "/tmp/payload.elf",
    # persistence locations that happen to use the .rules extension stay suspicious
    "/etc/udev/rules.d/99-persist.rules",
    "/etc/polkit-1/rules.d/10-admin.rules",
    "/etc/audit/rules.d/audit.rules",
    "/etc/udev/rules.d/suricata.rules",
    # a keyword in a web root is not a ruleset
    "/var/www/html/suricata.jsp",
    "/srv/snort/shell.php",
    # formats other software shares with ClamAV
    "C:\\Users\\a\\Documents\\stock.mdb",
    "/home/u/app/cache.ldb",
    "C:\\Users\\a\\Downloads\\invoice.exe",
    "",
    None,
])
def test_ordinary_files_are_not_detection_content(path):
    assert bc.detection_content_kind(path) is None


def test_file_paths_reads_the_decoded_fields_once_each():
    doc = {"decoded_fields": {"file.path": "/a/x.rules", "TargetFilename": "/a/x.rules", "file.name": "x.rules",
                              "winlog.event_data.TargetFilename": "C:\\y.yar"}}
    assert bc.file_paths(doc) == ["/a/x.rules", "C:\\y.yar", "x.rules"]
    assert bc.file_paths({}) == []
    assert bc.file_paths(None) == []


def test_hints_name_the_alert_the_path_and_why():
    hints = bc.hints_from_docs([
        ("a1", {"decoded_fields": {"file.path": "/tmp/s/suricata.rules"}}),
        ("a2", {"decoded_fields": {"file.path": "/var/www/shell.jsp"}}),
        ("a3", None),
    ])
    assert len(hints) == 1
    h = hints[0]
    assert (h["alert_id"], h["path"], h["kind"]) == ("a1", "/tmp/s/suricata.rules", "ids_ruleset")
    assert "false positive" in h["note"] and "executed" in h["note"]


def test_hints_for_case_reads_the_trigger_and_the_opening_alert():
    a_open, a_trig = uuid.uuid4(), uuid.uuid4()
    ev_open, ev_trig = uuid.uuid4(), uuid.uuid4()
    alerts = {a_open: SimpleNamespace(id=a_open, event_id=ev_open), a_trig: SimpleNamespace(id=a_trig, event_id=ev_trig)}
    docs = {str(ev_open): {"decoded_fields": {"file.path": "/var/lib/clamav/main.cvd"}},
            str(ev_trig): {"decoded_fields": {"file.path": "/tmp/x/suricata.rules"}}}
    fetched = []

    class DB:
        async def get(self, model, key):
            return alerts.get(key)

    async def get_log(doc_id):
        fetched.append(doc_id)
        return docs.get(doc_id)

    case = SimpleNamespace(alert_id=a_open)
    hints = _LOOP.run_until_complete(bc.hints_for_case(DB(), case, a_trig, get_log=get_log))
    assert [h["kind"] for h in hints] == ["ids_ruleset", "av_signatures"]
    assert fetched == [str(ev_trig), str(ev_open)]


def test_hints_for_case_adds_hints_from_approved_patterns_of_the_alerts_rule():
    from app.services.benign_learning import ApprovedPattern
    rule, a = uuid.uuid4(), uuid.uuid4()
    ev = uuid.uuid4()

    class DB:
        async def get(self, model, key):
            return SimpleNamespace(id=a, event_id=ev, rule_id=rule)

    async def get_log(doc_id):
        return {"decoded_fields": {"file.path": "/opt/acme/cache/x.dat"}}

    pats = [ApprovedPattern(id=uuid.uuid4(), rule_id=rule, pattern="/opt/acme/cache/*.dat", alert_count=2)]
    hints = _LOOP.run_until_complete(bc.hints_for_case(DB(), SimpleNamespace(alert_id=a, group_id="default"), None,
                                                       get_log=get_log, patterns=pats))
    assert [(h["kind"], h["pattern"]) for h in hints] == [("analyst_approved", "/opt/acme/cache/*.dat")]


def test_hints_for_case_survives_a_search_backend_error():
    a = uuid.uuid4()

    class DB:
        async def get(self, model, key):
            return SimpleNamespace(id=a, event_id=uuid.uuid4())

    async def get_log(doc_id):
        raise RuntimeError("es down")

    hints = _LOOP.run_until_complete(bc.hints_for_case(DB(), SimpleNamespace(alert_id=a), None, get_log=get_log))
    assert hints == []
