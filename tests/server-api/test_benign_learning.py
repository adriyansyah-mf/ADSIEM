"""Benign path patterns learned from alerts analysts marked false positive
(services/benign_learning.py): how paths are generalised into a pattern, what a
pattern matches, and which patterns are never proposed."""
import uuid

import pytest

from app.services import benign_learning as bl

RULE = uuid.uuid4()


def _s(path, alert=None, host="web01", rule=RULE, group="default"):
    return bl.Sample(group_id=group, rule_id=rule, rule_title="YARA Rule Matched On Endpoint",
                     alert_id=alert or uuid.uuid4(), hostname=host, path=path)


@pytest.mark.parametrize("path, expected", [
    ("/opt/acme/agent/cache/sigs.dat", ("/opt/acme/agent/cache", "sigs.dat")),
    ("C:\\ProgramData\\Acme\\Cache\\SIGS.DAT", ("c:/programdata/acme/cache", "sigs.dat")),
    # variable segments become *
    ("/opt/acme/cache/20261201/sigs.dat", ("/opt/acme/cache/*", "sigs.dat")),
    ("/opt/acme/cache/9f86d081884c7d65/sigs.dat", ("/opt/acme/cache/*", "sigs.dat")),
    ("/opt/acme/{3F2504E0-4F89-11D3-9A0C-0305E82C3301}/sigs.dat", ("/opt/acme/*", "sigs.dat")),
    ("/opt/acme/4.2.17/sigs.dat", ("/opt/acme/*", "sigs.dat")),
    ("/opt/acme/ab12cd34ef/sigs.dat", ("/opt/acme/*", "sigs.dat")),
    ("/tmp/tmpqcpgt83vacme-update/sigs.dat", ("/tmp/tmp*acme-update", "sigs.dat")),
    # user names are not part of a pattern
    ("/home/alice/.acme/sigs.dat", ("/home/*/.acme", "sigs.dat")),
    ("C:\\Users\\bob\\AppData\\Local\\Acme\\sigs.dat", ("c:/users/*/appdata/local/acme", "sigs.dat")),
    # kept as they are
    ("/usr/lib64/acme/sigs.dat", ("/usr/lib64/acme", "sigs.dat")),
])
def test_generalize(path, expected):
    assert bl.generalize(path) == expected


@pytest.mark.parametrize("path", ["sigs.dat", "", None, "relative/dir/x.dat", "/x.dat"])
def test_generalize_needs_an_absolute_path_with_a_folder(path):
    assert bl.generalize(path) is None


def test_pattern_matches_one_segment_per_star():
    p = "/opt/acme/cache/*/*.dat"
    assert bl.pattern_matches(p, "/opt/acme/cache/20261201/a.dat")
    assert bl.pattern_matches(p, "/OPT/Acme/cache/x/B.DAT")
    assert bl.pattern_matches("c:/programdata/acme/*.dat", "C:\\ProgramData\\Acme\\x.dat")
    assert not bl.pattern_matches(p, "/opt/acme/cache/a/b/c.dat")  # * never crosses a folder
    assert not bl.pattern_matches(p, "/opt/acme/cache/x/a.dat.jsp")
    assert not bl.pattern_matches(p, "/opt/acme/cache/a.dat")
    assert not bl.pattern_matches("/opt/a.b/*.dat", "/opt/aXb/x.dat")  # . is literal
    assert not bl.pattern_matches(p, None)


@pytest.mark.parametrize("pattern, reason", [
    ("/opt/acme/cache/*.dat", None),
    ("/home/*/.acme/sigs.dat", None),
    ("/tmp/tmp*acme-update/*.dat", None),
    ("/var/www/html/*.dat", "web_root"),
    ("/opt/zimbra/jetty/webapps/zimbra/*.dat", "web_root"),
    ("c:/inetpub/wwwroot/app/*.dat", "web_root"),
    ("/opt/acme/*.jsp", "executable_or_script"),
    ("/opt/acme/*.exe", "executable_or_script"),
    ("/opt/acme/*.so", "executable_or_script"),
    ("/opt/acme/*.ps1", "executable_or_script"),
    ("/opt/acme/agentd", "no_extension"),
    ("/tmp/*/*.dat", "too_broad"),
    ("/tmp/*.dat", "too_broad"),
    ("c:/users/*/appdata/local/temp/*.dat", "too_broad"),
    ("/home/*/downloads/*.dat", "too_broad"),
    ("/tmp/tmp*/*.dat", "too_broad"),
])
def test_unsafe_reason(pattern, reason):
    assert bl.unsafe_reason(pattern) == reason


def test_two_alerts_in_one_folder_make_a_proposal():
    a1, a2 = uuid.uuid4(), uuid.uuid4()
    out = bl.propose([_s("/opt/acme/cache/111111/a.dat", a1, "web01"),
                      _s("/opt/acme/cache/222222/b.dat", a2, "db01")])
    assert len(out) == 1
    p = out[0]
    assert (p.group_id, p.rule_id, p.pattern) == ("default", RULE, "/opt/acme/cache/*/*.dat")
    assert sorted(p.alert_ids) == sorted([a1, a2]) and p.host_count == 2
    assert {s["path"] for s in p.samples} == {"/opt/acme/cache/111111/a.dat", "/opt/acme/cache/222222/b.dat"}


def test_one_file_name_stays_in_the_pattern():
    out = bl.propose([_s("/opt/acme/111111/sigs.dat"), _s("/opt/acme/222222/sigs.dat")])
    assert [p.pattern for p in out] == ["/opt/acme/*/sigs.dat"]


def test_one_alert_is_not_a_pattern_and_the_same_alert_twice_counts_once():
    a = uuid.uuid4()
    assert bl.propose([_s("/opt/acme/cache/a.dat")]) == []
    assert bl.propose([_s("/opt/acme/cache/a.dat", a), _s("/opt/acme/cache/b.dat", a)]) == []


def test_rules_groups_and_extensions_are_kept_apart():
    other = uuid.uuid4()
    assert bl.propose([_s("/opt/acme/cache/a.dat"), _s("/opt/acme/cache/b.dat", rule=other)]) == []
    assert bl.propose([_s("/opt/acme/cache/a.dat"), _s("/opt/acme/cache/b.dat", group="g2")]) == []
    assert bl.propose([_s("/opt/acme/cache/a.dat"), _s("/opt/acme/cache/b.idx")]) == []


def test_unsafe_and_already_known_paths_are_not_proposed():
    assert bl.propose([_s("/var/www/html/a.dat"), _s("/var/www/html/b.dat")]) == []
    assert bl.propose([_s("/opt/acme/a.php"), _s("/opt/acme/b.php")]) == []
    # detection content is recognised by benign_context already
    assert bl.propose([_s("/opt/hunt/a.yar"), _s("/opt/hunt/b.yar")]) == []


def test_learned_hints_match_rule_and_path():
    pid = uuid.uuid4()
    pat = bl.ApprovedPattern(id=pid, rule_id=RULE, pattern="/opt/acme/cache/*.dat", alert_count=3)
    docs = [("a1", {"decoded_fields": {"file.path": "/opt/acme/cache/x.dat"}}, RULE),
            ("a2", {"decoded_fields": {"file.path": "/opt/acme/cache/x.dat"}}, uuid.uuid4()),  # other rule
            ("a3", {"decoded_fields": {"file.path": "/opt/acme/other/x.dat"}}, RULE),
            ("a4", None, RULE)]
    hints = bl.learned_hints(docs, [pat])
    assert len(hints) == 1
    h = hints[0]
    assert (h["alert_id"], h["path"], h["kind"], h["pattern"], h["pattern_id"]) == (
        "a1", "/opt/acme/cache/x.dat", bl.HINT_KIND, "/opt/acme/cache/*.dat", str(pid))
    assert "approved" in h["note"] and "executed" in h["note"]
    assert bl.learned_hints(docs, []) == []
