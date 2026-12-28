# tests/worker/test_agent_self.py
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

from worker.agent_self import is_agent_script_run  # noqa: E402

RUN = r"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\SIEMAgent\appcontrol\scripts\run.ps1"


def test_agent_script_run_is_recognised():
    assert is_agent_script_run({"ParentImage": r"C:\Program Files\SIEMAgent\siem-agent.exe", "CommandLine": RUN})


def test_exploit_protection_script_run_is_recognised():
    run = RUN.replace("\\appcontrol\\", "\\exploitguard\\")
    assert is_agent_script_run({"ParentImage": r"C:\Program Files\SIEMAgent\siem-agent.exe", "CommandLine": run})


def test_process_name_only_parent_is_recognised():
    assert is_agent_script_run({"process.parent.name": "siem-agent.exe", "process.command_line": RUN})


def test_other_parent_is_not_recognised():
    assert not is_agent_script_run({"ParentImage": r"C:\Windows\explorer.exe", "CommandLine": RUN})


def test_encoded_command_from_agent_is_not_recognised():
    # an encoded command has no script path in its command line
    line = "powershell.exe -NoProfile -EncodedCommand SQBFAFgA"
    assert not is_agent_script_run({"ParentImage": "siem-agent.exe", "CommandLine": line})


def test_script_outside_agent_folder_is_not_recognised():
    line = r"powershell.exe -File C:\Users\x\evil.ps1"
    assert not is_agent_script_run({"ParentImage": "siem-agent.exe", "CommandLine": line})


def test_dns_sinkhole_and_collector_script_runs_are_recognised():
    # the DNS sinkhole's NRPT apply and the live-response collectors (pslist,
    # persistence...) ran as SYSTEM -EncodedCommand / -Command: 5 rules fired on
    # every apply and every collection
    for line in (RUN.replace("\\appcontrol\\", "\\dnssink\\"),
                 r"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "
                 r"C:\ProgramData\SIEMAgent\collect\scripts\persistence-123.ps1"):
        assert is_agent_script_run({"ParentImage": r"C:\Program Files\SIEMAgent\siem-agent.exe", "CommandLine": line})


def _block(path):
    return {"event.action": "powershell_script_block", "EventID": "4104", "powershell.script_path": path,
            "ScriptBlockText": "$c = 'ADSIEM DNS sinkhole'; Add-DnsClientNrptRule -Namespace $ns"}


def test_script_block_of_an_agent_script_is_recognised():
    # 4104 has no parent: the script's path under the agent's state folder is the proof
    assert is_agent_script_run(_block(r"C:\ProgramData\SIEMAgent\dnssink\scripts\run.ps1"))
    assert is_agent_script_run(_block(r"c:\programdata\siemagent\collect\scripts\pslist-9.ps1"))


@pytest.mark.parametrize("path", [
    None, "", r"C:\Users\x\dnssink\scripts\run.ps1",  # an agent folder name anywhere else: not the agent
    r"C:\Users\x\AppData\Local\Temp\C:\ProgramData\SIEMAgent\dnssink\scripts\run.ps1",
    r"C:\ProgramData\SIEMAgent\dnssink\scripts\..\..\evil.ps1",
    r"C:\ProgramData\SIEMAgent\webblock\run.ps1", r"C:\ProgramData\SIEMAgent\dnssink\scripts\run.txt",
])
def test_script_block_elsewhere_is_not_recognised(path):
    assert not is_agent_script_run(_block(path))
