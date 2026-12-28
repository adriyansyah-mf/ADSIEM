# worker/worker/agent_self.py
"""The agent's own PowerShell runs: App Control, Exploit Protection, the DNS
sinkhole's NRPT rule and the live-response collectors (pslist, netstat,
users, persistence, services). The agent writes each script under its state
folder (<state>\\<component>\\scripts\\*.ps1, agent internal/appcontrol
ScriptFileRunner and internal/task emitPowerShell) and starts it with -File
as a child of siem-agent.exe. That is the agent's activity on the host, not
an attack, so the rules raise no alert for it (a case about the agent's own
run was the reason for this; the -EncodedCommand / -Command runs these
replaced fired five rules on every apply and every collection)."""
from __future__ import annotations

import re

AGENT_IMAGES = ("siem-agent.exe", "siem-agent")
COMPONENTS = ("appcontrol", "exploitguard", "dnssink", "collect")
SCRIPT_DIRS = tuple(f"\\{c}\\scripts\\" for c in COMPONENTS)

# A script block (4104) names no parent, so its path is the only proof: a .ps1
# straight in a component's scripts folder under the default state folder,
# which only SYSTEM and administrators can write (the installer's ACL).
# Anywhere else a folder of the same name is anyone's.
_AGENT_SCRIPT_PATH = re.compile(
    r"^[a-z]:\\programdata\\siemagent\\(?:" + "|".join(COMPONENTS) + r")\\scripts\\[^\\/]+\.ps1$")


def _base(p: str) -> str:
    return re.split(r"[\\/]", p)[-1].lower()


def _is_agent_script_block(event: dict) -> bool:
    if str(event.get("event.action") or "").lower() != "powershell_script_block":
        return False
    path = str(event.get("powershell.script_path") or "").strip().lower().replace("/", "\\")
    return bool(_AGENT_SCRIPT_PATH.match(path))


def is_agent_script_run(event: dict) -> bool:
    """True when the event is a process the agent started to run one of its
    own scripts (parent siem-agent, command line runs a .ps1 from a
    component's scripts folder), or the script block PowerShell logged for
    such a script (its path under the agent's state folder)."""
    if _is_agent_script_block(event):
        return True
    parent = str(event.get("ParentImage") or event.get("process.parent.name") or "")
    if _base(parent) not in AGENT_IMAGES:
        return False
    cmd = str(event.get("CommandLine") or event.get("process.command_line") or "").lower().replace("/", "\\")
    return any(d in cmd for d in SCRIPT_DIRS) and ".ps1" in cmd
