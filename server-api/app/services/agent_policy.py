# server-api/app/services/agent_policy.py
"""Per-group protection policy and exclusions for Linux and Windows agents.

A group without a policy uses the "default" group's; without that, the
built-in defaults (everything on, malware action from the global setting).
Agents get `policy_version` in heartbeats and fetch the policy when it
changes (POST /api/ingest/policy); the worker reads the alert exclusions."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
from typing import Literal

from pydantic import BaseModel, Field, field_serializer, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import AgentPolicy, MlFalsePositive
from app.services.agent_config import AgentConfigOverlay, config_version_of, dump_overlay

DEFAULT_GROUP = "default"
CACHE_SECONDS = 30.0
MAX_EXCLUSIONS = 500
# fleet-wide ML false positives sent with every policy (routes/ml_false_positives.py)
MAX_ML_FALSE_POSITIVES = 5000

Scope = Literal["prevention", "malware", "yara", "ransomware", "script", "ml", "ioa", "persistence", "alerts"]
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_HHMM = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]$")
_SCHEDULE = re.compile(r"^(mon|tue|wed|thu|fri|sat|sun|daily) ([01][0-9]|2[0-3]):[0-5][0-9]$")
_ABS = re.compile(r"^(/|[A-Za-z]:\\)")
_USB_ID = re.compile(r"^([0-9A-F]{4}):([0-9A-F]{4})(?::([^\s:]{1,128}))?$")
MAX_USB_ALLOW = 500
MAX_ROLLBACK_PATHS = 50
MAX_EXPLOIT_APPS = 100
_EXE = re.compile(r"^[a-z0-9][a-z0-9 ._()+-]{0,100}\.exe$")
MAX_LATERAL_ALLOW = 500
MAX_LATERAL_PORTS = 32


class Exclusion(BaseModel):
    """kind: path_prefix (a file or anything under a folder), image (the
    program: full path, or a file name to match it in any folder), sha256,
    command_line (substring). scopes: what it turns off for matches."""
    kind: Literal["path_prefix", "image", "sha256", "command_line"]
    value: str = Field(min_length=1, max_length=1024)
    scopes: list[Scope] = Field(min_length=1)
    comment: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def _check(self):
        v = self.value.strip()
        if self.kind == "sha256":
            v = v.lower()
            if not _SHA256.match(v):
                raise ValueError("sha256 exclusions need 64 hex characters")
        if self.kind == "path_prefix" and not _ABS.match(v):
            raise ValueError("path_prefix exclusions need an absolute path (/opt/app/ or C:\\Tools\\)")
        if self.kind == "command_line" and len(v) < 4:
            raise ValueError("command_line exclusions need at least 4 characters")
        self.value = v
        self.scopes = sorted(set(self.scopes))
        return self


class PolicySettings(BaseModel):
    prevention_enabled: bool = True          # execution prevention rules and known-malware blocking
    malware_action: Literal["off", "detect", "block"] | None = None  # None: the global setting
    yara_on_access: bool = True
    ransomware_mode: Literal["off", "report", "stop"] = "stop"
    ransomware_isolate: bool = False
    # ransomware rollback (agent/internal/rollback): auto keeps hourly snapshots of the user data
    # folders (rollback_paths; empty = each user's Documents, Desktop, Pictures, Downloads, and
    # /srv, /var/www on Linux) and puts back what a process changed once ransomware protection
    # stopped it. Costs disk (5 GB at most by default), so off by default.
    ransomware_rollback: Literal["off", "auto"] = "off"
    rollback_paths: list[str] = Field(default_factory=list, max_length=MAX_ROLLBACK_PATHS)
    notify_user: bool = True                 # pop-ups for the signed-in user (Windows)
    # scripts scanned with the YARA rules as they run (Windows: AMSI content; Linux: interpreters'
    # code); block stops the process on a high or critical match
    script_scan: Literal["off", "detect", "block"] = "detect"
    # the agent's own AMSI provider (agent/internal/amsi, Windows): on registers a small DLL Windows hands every
    # script, macro and in-memory .NET assembly to before it runs, deobfuscated; the agent judges it with the
    # script scan rules, and script_scan block refuses high and critical ones so they never run. off removes it.
    amsi_provider: Literal["off", "on"] = "off"
    # static ML on scanned files (EMBER model for PE, heuristic for ELF):
    # block quarantines files over the malicious threshold
    ml_action: Literal["off", "detect", "block"] = "detect"
    # YARA match on a file (agent/internal/yarascan): detect reports it; quarantine also locks the
    # file when the rule's severity is at least yara_quarantine_level, and stops the program that
    # dropped it when that program itself runs from temp, downloads or shared memory
    yara_action: Literal["detect", "quarantine"] = "detect"
    yara_quarantine_level: Literal["high", "critical"] = "critical"
    # Linux: a program outside the OS's directories is held at exec until the agent scanned it
    # (fanotify, fail open after 3 s); Windows scans each new program as it starts
    exec_scan: Literal["on", "off"] = "on"
    # indicators of attack: behaviour chains in a process tree (agent/internal/ioa),
    # reported as alerts; block also stops a high or critical chain's processes
    # (never Office, web servers or system processes) and quarantines a dropped program
    ioa: Literal["off", "detect", "block"] = "detect"
    # persistence guard (agent/internal/persist): new Run keys, services, scheduled tasks and
    # startup files (Windows), cron entries, systemd units, init scripts, shell profiles,
    # ld.so.preload, udev and autostart entries (Linux) are judged by what they run; detect
    # reports suspicious ones, block also takes them out (restorable: persistence_restore task)
    persistence: Literal["off", "detect", "block"] = "detect"
    # IP IoC blocklist (app/services/ip_blocks.py): detect reports connections to listed
    # addresses as ioc_match; block also drops them (nftables on Linux, WFP on Windows)
    ip_ioc: Literal["off", "detect", "block"] = "block"
    # Windows App Control (WDAC) built from the execution prevention rules: block rules
    # stop programs before they run (audit only logs what enforce would block); Linux
    # already blocks before execution with BPF LSM, so this is Windows only
    app_control: Literal["off", "audit", "enforce"] = "off"
    # exploit protection (agent/internal/exploitguard), the OS's own mitigations, no driver:
    # Windows Exploit Protection for Office, PDF readers, Java, archivers (+ exploit_protection_apps):
    # audit logs what the image-load and payload (EAF/IAF/ROP) mitigations would block; enforce adds
    # DEP, SEHOP, bottom-up ASLR, CFG and the image-load blocks (payload ones stay in audit).
    # Linux: kernel hardening sysctls (ptrace scope, kptr/dmesg restrict, unprivileged BPF, ...):
    # audit reports weak ones, enforce raises them. What the agent changed is put back on off.
    exploit_protection: Literal["off", "audit", "enforce"] = "off"
    exploit_protection_apps: list[str] = Field(default_factory=list, max_length=MAX_EXPLOIT_APPS)
    # credential protection (agent/internal/credguard, Windows), the OS's own protection of LSASS, no driver:
    # audit reports WDigest cleartext caching, and LSA protection or Credential Guard left off where the host
    # could run them, and turns on LSASS audit mode (CodeIntegrity 3065/3066 name plug-ins LSA protection would
    # refuse); enforce sets LSA protection (RunAsPPL 2, no UEFI lock, Windows 11 22H2+), WDigest off and
    # Credential Guard (only where virtualization-based security already runs). A restart applies them; what
    # the agent changed is put back on off, and a setting weakened while in enforce is set again and reported.
    credential_protection: Literal["off", "audit", "enforce"] = "off"
    # USB mass storage (agent/internal/usbguard): audit reports every stick or external disk
    # plugged in; block cuts off those not on usb_allow (Linux: USB authorization, Windows:
    # eject). Keyboards, mice and other USB classes are never touched.
    # read_only (agent/internal/devcontrol): reported like audit, and every USB disk plugged in after it is set
    # can be read but not written (Windows Removable Storage Access policy, Linux udev blockdev --setro)
    usb_storage: Literal["off", "audit", "read_only", "block"] = "audit"
    # phones, cameras and media players over MTP/PTP (Windows Portable Devices, agent/internal/devcontrol):
    # audit reports each one connected; block denies reading and writing them (Windows policy, no driver)
    portable_devices: Literal["off", "audit", "block"] = "off"
    # Bluetooth (Windows): audit reports each newly paired device; never blocked (keyboards, mice)
    bluetooth: Literal["off", "audit"] = "off"
    # VID:PID (every unit of a model) or VID:PID:SERIAL (one unit), hex as lsusb / Device Manager show it
    usb_allow: list[str] = Field(default_factory=list, max_length=MAX_USB_ALLOW)
    # lateral movement (agent/internal/lateral): the remote administration ports (lateral_ports, empty:
    # SSH 22, RPC 135, NetBIOS 139, SMB 445, RDP 3389, WinRM 5985/5986). audit reports inbound
    # connections to them from outside lateral_allow; block drops them (nftables on Linux, WFP or netsh
    # on Windows; open sessions stay up). The SIEM server, the gateway and loopback are always allowed.
    lateral_movement: Literal["off", "audit", "block"] = "off"
    # addresses or CIDRs that may reach those ports: jump hosts, admin subnets, backup and management
    # servers, domain controllers (block needs at least one)
    lateral_allow: list[str] = Field(default_factory=list, max_length=MAX_LATERAL_ALLOW)
    lateral_ports: list[int] = Field(default_factory=list, max_length=MAX_LATERAL_PORTS)
    # managed browser policies (agent/internal/browserpolicy): on turns DNS over HTTPS off
    # (Chrome, Edge, Chromium, Brave, Firefox) and blocks extensions asking for the proxy
    # permission (VPN/proxy extensions, Chromium browsers), so the web block holds in the
    # browser; an administrator's own values are kept. off removes the agent's ones.
    browser_policy: Literal["off", "on"] = "off"
    # DNS sinkhole (agent/internal/dnssink): on blocks every subdomain of the web block's manual
    # and alert domains (at most 500) through a resolver on the agent that the OS sends only
    # those names to: an NRPT rule on Windows, routing domains in systemd-resolved on Linux.
    dns_sinkhole: Literal["off", "on"] = "off"
    # vulnerable drivers (agent/internal/drivers, Windows): every loaded driver is checked against
    # the known-malware set, whose loldrivers source lists drivers abused to reach the kernel (BYOVD).
    # detect reports; block also disables the driver's service (never a boot-start one), quarantines
    # the file and turns on Windows' Microsoft Vulnerable Driver Blocklist (effective after a restart).
    vulnerable_drivers: Literal["off", "detect", "block"] = "detect"
    # scheduled file scans (agent local time): quick every day at HH:MM;
    # full on "<mon..sun> HH:MM" or "daily HH:MM". "" is off.
    quick_scan_time: str = Field(default="", max_length=32)
    full_scan_schedule: str = Field(default="", max_length=32)
    exclusions: list[Exclusion] = Field(default_factory=list, max_length=MAX_EXCLUSIONS)
    # part of the agents' config.yaml (services/agent_config.py); None: the local config
    agent_config: AgentConfigOverlay | None = None

    @field_serializer("agent_config")
    def _agent_config(self, v: AgentConfigOverlay | None) -> dict | None:
        return dump_overlay(v)  # only the fields set; nothing set is None

    @field_validator("quick_scan_time")
    @classmethod
    def _quick(cls, v: str) -> str:
        v = v.strip()
        if v and not _HHMM.match(v):
            raise ValueError("quick_scan_time: HH:MM (24 h) or empty")
        return v

    @field_validator("full_scan_schedule")
    @classmethod
    def _full(cls, v: str) -> str:
        v = " ".join(v.lower().split())
        if v and not _SCHEDULE.match(v):
            raise ValueError("full_scan_schedule: '<mon..sun|daily> HH:MM' or empty")
        return v

    @field_validator("rollback_paths")
    @classmethod
    def _rollback_paths(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            p = raw.strip()
            if not p:
                continue
            absolute = p.startswith("/") or (len(p) >= 3 and p[1] == ":" and p[2] in "\\/") or p.startswith("\\\\")
            if not absolute or len(p) > 400 or any(c in p for c in "\0\n\r*?"):
                raise ValueError(f"rollback_paths: {raw!r} is not an absolute folder path (no wildcards)")
            if p in ("/", "\\") or (len(p) <= 3 and p[1:2] == ":"):
                raise ValueError(f"rollback_paths: {raw!r} is a whole drive; name the folders to keep")
            if p not in out:
                out.append(p)
        return out

    @field_validator("exploit_protection_apps")
    @classmethod
    def _exploit_apps(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            name = raw.strip().lower()
            if not name:
                continue
            if not _EXE.match(name):
                raise ValueError(f"exploit_protection_apps: {raw!r} is not a program file name (winword.exe), not a path")
            if name not in out:
                out.append(name)
        return out

    @field_validator("usb_allow")
    @classmethod
    def _usb_allow(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            entry = raw.strip()
            m = _USB_ID.match(entry.upper())
            if not m:
                raise ValueError(f"usb_allow: {raw!r} is not VID:PID or VID:PID:SERIAL (hex, e.g. 0781:5567)")
            vid, pid = m.group(1), m.group(2)
            serial = entry.split(":", 2)[2] if m.group(3) else None  # keep the serial as written
            norm = f"{vid}:{pid}" + (f":{serial}" if serial else "")
            if norm.upper() not in {x.upper() for x in out}:
                out.append(norm)
        return out

    @field_validator("lateral_allow")
    @classmethod
    def _lateral_allow(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            entry = raw.strip()
            if not entry:
                continue
            try:
                net = str(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                raise ValueError(f"lateral_allow: {raw!r} is not an IP address or CIDR (10.0.5.0/24, 192.0.2.7)")
            if net not in out:
                out.append(net)
        return out

    @field_validator("lateral_ports")
    @classmethod
    def _lateral_ports(cls, v: list[int]) -> list[int]:
        for p in v:
            if not 1 <= p <= 65535:
                raise ValueError(f"lateral_ports: {p} is not a TCP port")
        return sorted(set(v))

    @model_validator(mode="after")
    def _lateral_block_needs_allow(self):
        if self.lateral_movement == "block" and not self.lateral_allow:
            raise ValueError("lateral_movement block needs lateral_allow: name the jump hosts and admin "
                             "networks that manage these hosts, or they lose SSH / RDP / WinRM to them")
        return self

    @field_validator("exclusions")
    @classmethod
    def _unique(cls, v: list[Exclusion]) -> list[Exclusion]:
        seen, out = set(), []
        for e in v:
            key = (e.kind, e.value.lower())
            if key not in seen:
                seen.add(key)
                out.append(e)
        return out


def version_of(settings: dict) -> str:
    if "agent_config" in settings and settings["agent_config"] is None:
        # policies without an overlay keep the version they had before it existed
        settings = {k: v for k, v in settings.items() if k != "agent_config"}
    return hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()[:16]


_cache: dict[str, tuple[float, dict]] = {}


def invalidate() -> None:
    _cache.clear()


async def ml_false_positives(db: AsyncSession) -> list[str]:
    """SHA-256 of the files the static ML check is wrong about (every group)."""
    rows = await db.execute(select(MlFalsePositive.sha256).order_by(MlFalsePositive.sha256)
                            .limit(MAX_ML_FALSE_POSITIVES))
    return list(rows.scalars().all())


async def effective(db: AsyncSession, group_id: str | None) -> dict:
    """{"group": the group whose policy applies, "settings": validated dict, "version": hash,
    "config_version": hash of settings.agent_config alone ("" for none),
    "ml_false_positives": hashes for_agent adds}. The version covers the false
    positives and the overlay too, so agents fetch the policy again when either
    changes; config_version changes only with the overlay (agents restart for it)."""
    group_id = group_id or DEFAULT_GROUP
    now = time.monotonic()
    hit = _cache.get(group_id)
    if hit and now - hit[0] < CACHE_SECONDS:
        return hit[1]
    row = await db.get(AgentPolicy, group_id)
    source = group_id
    if row is None and group_id != DEFAULT_GROUP:
        row, source = await db.get(AgentPolicy, DEFAULT_GROUP), DEFAULT_GROUP
    if row is None:
        source = "built-in"
    fps = await ml_false_positives(db)
    out = _resolved(source, row.settings if row else {}, fps)
    out["staged"] = None
    if row is not None and row.staged_settings is not None and row.staged_ring is not None:
        out["staged"] = {"ring": row.staged_ring, "by": row.staged_by,
                         "at": row.staged_at.isoformat() if row.staged_at else None,
                         **_resolved(source, row.staged_settings, fps)}
    _cache[group_id] = (now, out)
    return out


def _resolved(source: str, raw: dict, fps: list[str]) -> dict:
    settings = PolicySettings.model_validate(raw or {}).model_dump()
    version = version_of({**settings, "ml_false_positives": fps} if fps else settings)
    return {"group": source, "settings": settings, "version": version,
            "config_version": config_version_of(settings["agent_config"]), "ml_false_positives": fps}


def agent_effective(eff: dict, update_ring: int | None) -> dict:
    """The policy one agent runs: the group's staged change when the agent's
    update ring (0 canary, 1 early, 2 everyone; agents/AgentUpdatesPage) is
    in the stage, otherwise the group's policy."""
    staged = eff.get("staged")
    ring = 2 if update_ring is None else update_ring
    if staged and ring <= staged["ring"]:
        return staged
    return eff


def for_agent(eff: dict) -> dict:
    """The policy as agents get it: the ML false positives become sha256
    exclusions with the ml scope, which every agent with static ML honours.
    config_version goes at the top level (policy.Policy.ConfigVersion), and
    settings carry no agent_config key when the group has no overlay."""
    have = {e["value"] for e in eff["settings"]["exclusions"] if e["kind"] == "sha256" and "ml" in e["scopes"]}
    extra = [{"kind": "sha256", "value": h, "scopes": ["ml"], "comment": "ML false positive"}
             for h in eff["ml_false_positives"] if h not in have]
    settings = {**eff["settings"], "exclusions": eff["settings"]["exclusions"] + extra}
    if settings.get("agent_config") is None:
        settings.pop("agent_config", None)
    return {"group": eff["group"], "settings": settings, "version": eff["version"],
            "config_version": eff["config_version"]}
