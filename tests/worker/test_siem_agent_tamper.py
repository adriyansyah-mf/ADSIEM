# tests/worker/test_siem_agent_tamper.py
"""Agent tamper detection: health events (worker.agent_health) and tamper commands
through the shipped decoders and rules."""
import asyncio
import glob
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest

from worker.agent_health import LOG_TYPE, health_event, health_line
from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")


def _load(pattern):
    return [open(p).read() for p in sorted(glob.glob(os.path.join(ROOT, pattern)))]


@pytest.fixture(scope="module")
def engines():
    import yaml
    decoders = sorted(_load("decoders/*.yaml"), key=lambda c: yaml.safe_load(c).get("priority", 100))
    dec = DecoderEngine()
    dec.load_from_yaml_list(decoders)
    sig = SigmaEngine()
    sig.load_from_yaml_list(_load("rules/*.yaml"))
    assert not sig.load_errors, sig.load_errors
    return dec, sig


def _titles(engines, log_type, line):
    dec, sig = engines
    event, _ = dec.decode_named(log_type, line)
    matches = asyncio.run(sig.evaluate(dict(event, raw_message=line, log_type=log_type)))
    return event, [m["title"] for m in matches]


def test_health_lines_quote_what_the_kv_parser_unescapes(engines):
    line = health_line("agent_stopped", reason="service_stop", note='a "quoted" C:\\path', empty="")
    assert line == 'event=agent_stopped reason=service_stop note="a \\"quoted\\" C:\\\\path"'
    from worker.decoder_engine import _parse_kv
    assert _parse_kv(line)["note"] == 'a "quoted" C:\\path'
    ev = health_event("agent_offline", agent_id=None, group_id="blue", hostname="web01", last_seen="x")
    assert ev["log_type"] == LOG_TYPE and ev["agent_id"] == "" and ev["group_id"] == "blue"


@pytest.mark.parametrize("line,title", [
    (health_line("agent_stopped", reason="service_stop", version="1.7.0"), "SIEM Agent Stopped"),
    (health_line("agent_offline", last_seen="2026-10-19T10:00:00+00:00"), "SIEM Agent Stopped Reporting"),
    (health_line("agent_integrity_changed", file="binary", previous="a" * 64, current="b" * 64),
     "SIEM Agent Binary Modified"),
    (health_line("agent_integrity_changed", file="config", previous="a" * 64, current="b" * 64),
     "SIEM Agent Config Modified"),
    (health_line("agent_logs_silent", silent_minutes=300, last_log="2026-10-19T05:00:00+00:00"),
     "SIEM Agent Logs Stopped"),
    (health_line("agent_evidence_blocked", reason="journal_unavailable", queued_events=0),
     "SIEM Agent Evidence Delivery Blocked"),
    (health_line("agent_evidence_blocked", reason="sender_auth_blocked", blocked_since="2026-11-14T05:00:00+00:00",
                 queued_events=40), "SIEM Agent Evidence Delivery Blocked"),
    (health_line("agent_heartbeat_anomaly", kind="duplicate_session", session="ab12", seq=7),
     "SIEM Agent Heartbeat Spoofing"),
    (health_line("agent_heartbeat_anomaly", kind="replay", session="ab12", seq=3), "SIEM Agent Heartbeat Spoofing"),
    (health_line("agent_heartbeat_anomaly", kind="no_flow_poll", last_poll="2026-10-19T05:00:00+00:00"),
     "SIEM Agent Heartbeat Without Live Response"),
])
def test_health_events_alert(engines, line, title):
    event, titles = _titles(engines, LOG_TYPE, line)
    assert event["event.category"] == "agent_health"
    assert titles == [title]


@pytest.mark.parametrize("line", [
    health_line("agent_stopped", reason="system_shutdown"),
    health_line("agent_offline_mass", count=12, hosts="a,b"),
])
def test_shutdowns_and_fleet_outages_do_not_alert(engines, line):
    assert _titles(engines, LOG_TYPE, line)[1] == []


def _sysmon(image, cmd):
    return ('EventID=1 Channel="Microsoft-Windows-Sysmon/Operational" Computer="WIN01" '
            f'Image="{image}" CommandLine="{cmd}" User="CORP\\\\bob"')


@pytest.mark.parametrize("log_type,line", [
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\sc.exe", "sc stop SIEMAgent")),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\sc.exe", "sc.exe config SIEMAgent start= disabled")),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\net.exe", "net stop \\\"SIEM Agent\\\"")),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\taskkill.exe", "taskkill /F /IM siem-agent.exe")),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                               "powershell -c Stop-Service SIEMAgent -Force")),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\reg.exe",
                               "reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\SIEMAgent /v Start /d 4 /f")),
    ("windows_security", 'EventID=4688 Channel="Security" Computer="WIN01" '
                         'NewProcessName="C:\\Windows\\System32\\sc.exe" CommandLine="sc delete SIEMAgent"'),
    ("linux_process_exec", "Image=/usr/bin/apt-get CommandLine=\"apt-get purge -y siem-agent\" PID=1 PPID=1 User=0"),
    ("linux_process_exec", "Image=/usr/bin/rpm CommandLine=\"rpm -e siem-agent\" PID=1 PPID=1 User=0"),
    ("linux_process_exec", "Image=/usr/bin/rm CommandLine=\"rm -f /usr/bin/siem-agent\" PID=1 PPID=1 User=0"),
    ("linux_process_exec", "Image=/usr/bin/chmod CommandLine=\"chmod 000 /usr/bin/siem-agent\" PID=1 PPID=1 User=0"),
    # blinding the agent: its ETW sessions stopped or their providers removed
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\logman.exe", "logman stop SIEMAgent-Process -ets")),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\logman.exe",
                               "logman update trace SIEMAgent-Network --p Microsoft-Windows-Kernel-Network -ets")),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                               "powershell Remove-EtwTraceProvider -SessionName SIEMAgent-DNS -Guid x")),
    # taking the install folder over to replace or lock the binary
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\takeown.exe",
                               "takeown /f C:\\\\Program Files\\\\SIEMAgent\\\\siem-agent.exe")),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\icacls.exe",
                               "icacls C:\\\\Program Files\\\\SIEMAgent /deny SYSTEM:F")),
])
def test_tamper_commands_alert(engines, log_type, line):
    assert "SIEM Agent Tampering Command" in _titles(engines, log_type, line)[1]


@pytest.mark.parametrize("log_type,line", [
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\sc.exe", "sc query SIEMAgent")),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\sc.exe", "sc stop Spooler")),
    ("linux_process_exec", "Image=/usr/bin/apt-get CommandLine=\"apt-get install -y ./siem-agent_1.7.0_amd64.deb\" "
                           "PID=1 PPID=1 User=0"),
    ("linux_process_exec", "Image=/usr/bin/dpkg CommandLine=\"/usr/bin/dpkg --status-fd 46 --no-triggers --unpack "
                           "--auto-deconfigure /var/cache/apt/archives/siem-agent_1.7.0_amd64.deb\" PID=1 PPID=1 User=0"),
    ("linux_process_exec", "Image=/usr/bin/cat CommandLine=\"cat /etc/siem-agent/config.yaml\" PID=1 PPID=1 User=0"),
    # the Windows installer locking its data folder down
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\icacls.exe",
                               "icacls C:\\\\ProgramData\\\\SIEMAgent /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F")),
    # the package's own postinst
    ("linux_process_exec", "Image=/usr/bin/chmod CommandLine=\"chmod 600 /etc/siem-agent/config.yaml\" PID=1 PPID=1 User=0"),
    ("linux_process_exec", "Image=/usr/bin/chown CommandLine=\"chown -R siem-agent:siem-agent /var/lib/siem-agent\" "
                           "PID=1 PPID=1 User=0"),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\logman.exe", "logman query -ets")),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\logman.exe", "logman stop MyTrace -ets")),
    ("windows_sysmon", _sysmon("C:\\Windows\\System32\\icacls.exe", "icacls C:\\\\Tools /grant bob:F")),
])
def test_queries_and_upgrades_are_not_tampering(engines, log_type, line):
    assert "SIEM Agent Tampering Command" not in _titles(engines, log_type, line)[1]


def test_wfp_filters_and_blocks_against_the_agent(engines):
    title = "SIEM Agent Network Blocked by WFP"
    filt = ('EventID=5447 Channel="Security" Computer="WIN01" ChangeType="Add" FilterName="Custom Outbound Filter" '
            'Conditions="Application Name: \\\\device\\\\harddiskvolume3\\\\program files\\\\siemagent\\\\{}"')
    assert title in _titles(engines, "windows_security", filt.format("siem-agent.exe"))[1]
    assert title not in _titles(engines, "windows_security", filt.format("chrome.exe"))[1]
    blocked = ('EventID=5157 Channel="Security" Computer="WIN01" Direction="%%14593" '
               'Application="\\\\device\\\\harddiskvolume3\\\\program files\\\\siemagent\\\\siem-agent.exe" '
               'DestAddress="203.0.113.10" DestPort="443"')
    assert title in _titles(engines, "windows_security", blocked)[1]


def test_windows_service_start_type_and_registry(engines):
    _, titles = _titles(engines, "windows_system",
                        'EventID=7040 Channel="System" Computer="WIN01" param1="SIEM Agent" '
                        'param2="auto start" param3="disabled" param4="SIEMAgent"')
    assert "SIEM Agent Service Tampering" in titles
    reg = ('EventID=13 Channel="Microsoft-Windows-Sysmon/Operational" Computer="WIN01" EventType="SetValue" '
           'TargetObject="HKLM\\System\\CurrentControlSet\\Services\\SIEMAgent\\Start" Details="DWORD (0x00000004)" '
           'Image="{}"')
    assert "SIEM Agent Service Tampering" in _titles(
        engines, "windows_sysmon", reg.format("C:\\Windows\\regedit.exe"))[1]
    assert "SIEM Agent Service Tampering" not in _titles(
        engines, "windows_sysmon", reg.format("C:\\Windows\\System32\\services.exe"))[1]


def test_windows_service_start_type_from_the_agent_registry_watcher(engines):
    """Without Sysmon: the agent's own registry watcher reports the start type."""
    line = ('EventID=13 Channel="ETW" Provider="SIEMAgent-Registry" EventType="SetValue" '
            'TargetObject="HKLM\\SYSTEM\\CurrentControlSet\\Services\\{}\\Start" Details="DWORD (0x00000004)"')
    assert "SIEM Agent Service Tampering" in _titles(engines, "windows_etw_registry", line.format("SIEMAgent"))[1]
    assert "SIEM Agent Service Tampering" not in _titles(engines, "windows_etw_registry", line.format("Spooler"))[1]


@pytest.mark.parametrize("event,fields,title", [
    ("agent_sensor_stopped", {"sensor": "etw", "error": "ETW session stopped"},
     "SIEM Agent Telemetry Sensor Stopped"),
    ("agent_sensor_silent", {"sensor": "procexec", "silent_minutes": 60, "events": 900},
     "SIEM Agent Telemetry Sensor Silent"),
    ("agent_sensor_events_lost", {"sensor": "etw", "lost": 5000, "lost_total": 5100},
     "SIEM Agent Telemetry Sensor Losing Events"),
])
def test_sensor_health_events_raise_their_alert(engines, event, fields, title):
    line = health_line(event, version="1.26.0", **fields)
    decoded, titles = _titles(engines, LOG_TYPE, line)
    assert decoded["event.action"] == event and decoded["agent.sensor"] == fields["sensor"]
    assert [t for t in titles if t.startswith("SIEM Agent Telemetry")] == [title]
