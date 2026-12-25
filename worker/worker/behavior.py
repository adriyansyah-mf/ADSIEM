# worker/worker/behavior.py
"""Behaviour baselines from the agents' own telemetry (Linux eBPF / ss
fallback and Windows ETW alike), per host, in Redis:

- rare parent → child: a process pair this host never ran, that at most
  RARE_FLEET hosts of the group ever ran (Office → cmd, a web server → sh).
- new rare executable: a program started from a user-writable folder (temp,
  downloads, a profile, /tmp, /dev/shm) that this host never ran and no other
  host of the group runs.
- rare program hash: a program the agent hashed as it started (program_seen,
  agent/internal/filetrust sighting.go) whose SHA-256 this host never ran and
  no other host of the group runs, that no trusted signature vouches for, and
  that runs from outside the user-writable folders (those are the path rule
  above): a tool dropped in a tools folder on C: or in /opt, a payload on a
  mounted disk image (drive E:), a renamed copy of something seen nowhere else.
- beaconing: one program connecting to the same external address and port
  at a steady rhythm (at least BEACON_MIN_CONNECTIONS, median gap
  10 s - 6 h, jitter at most BEACON_MAX_JITTER; or, over at least
  BEACON_JITTERED_MIN_CONNECTIONS, jitter up to BEACON_JITTERED_MAX with the
  gaps still bounded, as Cobalt Strike / Mythic jitter makes them): what C2
  implants do.
- beaconing spread: past BEACON_FLEET_MAX hosts a destination is taken for a
  fleet service and per-host beaconing goes quiet, but hosts that picked up
  the timer after learning are counted; once more than BEACON_FLEET_MAX did,
  one fleet-level finding per destination and day says the timer is spreading
  (a worm or a mass-deployed implant, or a new rollout to add to the ignore
  list). A program in a user-writable folder is never a fleet service.
- DNS tunnel: one program on a host resolving at least DNS_TUNNEL_MIN_NAMES
  distinct long, random-looking names under one registered domain within
  DNS_TUNNEL_WINDOW: data carried in DNS (iodine, dnscat2, DNS C2 channels),
  whatever the domain's reputation.
- new listener: a program bound a port this host never saw it bind (ports
  from EPHEMERAL_FROM up count as one), that at most RARE_FLEET hosts of the
  group bind: a bind shell or backdoor listener. Loopback and port 0 (the
  kernel picks) are left out. Agent bind events carry no protocol and also
  fire for UDP clients, so a fixed list of daemons cannot tell a listener
  apart; the host's own history can.

A host learns for `behavior_learning_hours` (platform setting, default 72)
from its first telemetry before first-seen detections report anything.
Programs are remembered by where they run from with the parts of the folder
that change every run or update folded (exe_key), so an installer unpacked to a
new GUID folder under %TEMP% each run is one program, not a new one each time.

Beaconing is still reported while a host learns (an implant may predate the
agent), but a program that kept a rhythm on a port during learning is the
host's own timer: after learning it is not reported again, whatever address
it calls (cloud services rotate them). That covers small deployments, where
the fleet check (BEACON_FLEET_MAX hosts) never applies. A program is known by
its full path where the telemetry has one (Windows Image, Linux exe=), so a
lookalike svchost.exe in a temp folder is not the system's svchost timer.
Programs and addresses in `behavior_beacon_ignore` (platform setting: names,
full paths, IPs or CIDRs, comma separated) are never beaconing; a bare name
does not cover a copy running from a user-writable folder. The DNS tunnel
check learns the same way and skips the domains in
`behavior_dns_tunnel_ignore`.

Findings go back into the log stream as siem_behavior lines, so decoders,
Sigma rules (rules/behavior_*.yaml), dedup and AI triage handle them like
any detection. Never raises into the pipeline (the caller also guards)."""
from __future__ import annotations

import ipaddress
import math
import re
import statistics
import time
from datetime import datetime, timezone
from functools import lru_cache

import structlog

from worker.config import REDIS_STREAM_KEY
from worker.settings_cache import get_setting

log = structlog.get_logger()

LOG_TYPE = "siem_behavior"
DEFAULT_LEARNING_HOURS = 72
RARE_FLEET = 2                 # a parent → child pair this many hosts ran is still rare
MAX_HOST_SET = 50_000          # first-seen memory per host and kind; past it nothing new is learned
BASELINE_TTL = 90 * 86400
BEACON_MIN_CONNECTIONS = 8
BEACON_KEEP = 30
BEACON_MIN_GAP, BEACON_MAX_GAP = 10.0, 6 * 3600.0
BEACON_MAX_JITTER = 0.2        # median absolute deviation of the gaps / their median
# implants that randomise their sleep (Cobalt Strike jitter 80 %, Mythic +/-50 %)
# go past BEACON_MAX_JITTER; with more connections, a looser jitter still counts
# as long as the gaps stay bounded (p90 / p10), which a person browsing never does
BEACON_JITTERED_MAX = 0.4
BEACON_JITTERED_MIN_CONNECTIONS = 12
BEACON_JITTERED_SPREAD = 5.0
BEACON_FLEET_MAX = 3           # beyond this many hosts, the destination is a fleet service (updates, monitoring)
BEACON_REPORT_EVERY = 86400
FLEET_TTL = 7 * 86400
DNS_TUNNEL_MIN_NAMES = 30      # distinct random-looking names under one domain ...
DNS_TUNNEL_WINDOW = 3600       # ... within this many seconds
DNS_TUNNEL_LABEL_MIN = 20      # characters of the part left of the registered domain
DNS_TUNNEL_ENTROPY = 3.5       # bits per character; hex is up to 4, words around 3
DNS_TUNNEL_KEEP = 500          # names remembered per host, domain and window
NOISY_PORTS = {53, 123, 137, 138, 5353}  # DNS, NTP, NetBIOS, mDNS: periodic by design

PROCESS_TYPES = {"linux_process_exec", "windows_etw_process"}
# the SIEM agent itself: agents before 1.27.1 reported their own connections to
# the server (a feedback loop); they are never beaconing, UEBA or lateral input
AGENT_PROGRAMS = {"siem-agent", "siem-agent.exe", "agent"}
NETWORK_TYPES = {"linux_network_connect", "linux_network_snapshot", "windows_etw_network"}
DNS_TYPES = {"linux_dns_query", "windows_etw_dns"}  # and windows_sysmon lines that are dns_query
LISTEN_TYPES = {"linux_network_bind"}
PROGRAM_TYPES = {"program_seen"}
TRUSTED_SIGNATURES = {"verified", "catalog"}
EPHEMERAL_FROM = 32768

_USER_WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/run/user/", "/root/",
                  "\\users\\", "\\programdata\\", "\\windows\\temp\\", "\\$recycle.bin\\", "\\perflogs\\")


def _k(*parts) -> str:
    return "siem:bhv:" + ":".join(str(p) for p in parts)


def _base(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _quote(value) -> str:
    s = str(value)
    if s and not any(c in s for c in ' "=\\'):
        return s
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def line(event: str, **fields) -> str:
    return " ".join([f"event={event}"] + [f"{k}={_quote(v)}" for k, v in fields.items() if v not in (None, "")])


_GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?")
_HEX_ID = re.compile(r"(?=[a-f]*\d)[0-9a-f]{8,}")
# unpack folders installers and runtimes name at random: NSIS nsXXXX.tmp, Inno
# is-XXXXX.tmp, 7-Zip SFX 7zSXXXX, Python tempfile tmpXXXXXX, PyInstaller _MEIxxxx
_RANDOM_DIR = re.compile(r"(?<=[\\/])(?:ns|is-|7zs|tmp|_mei)[0-9a-z]{3,}(?:\.tmp)?(?=[\\/])")
_DIGITS = re.compile(r"\d+")


def exe_key(image: str) -> str:
    """The program for first-seen baselines: its path lowercased, with GUIDs,
    hex ids, random unpack folders and numbers in the folder part folded, so
    %TEMP%\\{GUID}\\setup.exe, /tmp/go-build123/b001/exe/main or
    app-1.0.9001\\app.exe stays one program across runs and updates. The file
    name is kept as is: a dropper that names itself at random is still new."""
    p = image.lower()
    cut = max(p.rfind("/"), p.rfind("\\")) + 1
    folder = _GUID.sub("{guid}", p[:cut])
    folder = _RANDOM_DIR.sub("<tmp>", folder)
    folder = _HEX_ID.sub("#", folder)
    return _DIGITS.sub("#", folder) + p[cut:]


def user_writable(path: str) -> bool:
    p = path.lower().replace("/", "\\") if ":" in path[:3] else path.lower()
    return any(m in p for m in _USER_WRITABLE)


def beacon_stats(times: list[float]) -> tuple[float, float] | None:
    """(median gap, jitter) of connection times, or None when they are not a steady rhythm."""
    ts = sorted(set(round(t, 1) for t in times))
    gaps = [b - a for a, b in zip(ts, ts[1:]) if b - a >= 1.0]
    if len(gaps) < BEACON_MIN_CONNECTIONS - 1:
        return None
    med = statistics.median(gaps)
    if not BEACON_MIN_GAP <= med <= BEACON_MAX_GAP:
        return None
    jitter = statistics.median(abs(g - med) for g in gaps) / med
    if jitter <= BEACON_MAX_JITTER:
        return med, jitter
    if jitter <= BEACON_JITTERED_MAX and len(gaps) >= BEACON_JITTERED_MIN_CONNECTIONS - 1:
        deciles = statistics.quantiles(gaps, n=10)
        if deciles[-1] <= deciles[0] * BEACON_JITTERED_SPREAD:
            return med, jitter
    return None


_TWO_PART_SLD = {"co", "com", "net", "org", "ac", "gov", "edu", "or", "ne", "go", "mil", "sch", "web", "biz"}


def registered_domain(name: str) -> str:
    """The registered domain of a DNS name, without a suffix list: the last two
    labels, three under a ccTLD's second level (example.co.uk, example.co.id);
    "" for a bare label or an address."""
    labels = [x for x in name.lower().rstrip(".").split(".") if x]
    if len(labels) < 2 or labels[-1].isdigit():
        return ""
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _TWO_PART_SLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def random_looking(prefix: str) -> bool:
    """Whether the part of a name left of its registered domain looks like
    encoded data: long and high-entropy (base32/base64/hex), not words or a
    reversed IP."""
    s = prefix.replace(".", "").replace("-", "").replace("_", "")
    return len(s) >= DNS_TUNNEL_LABEL_MIN and _entropy(s) >= DNS_TUNNEL_ENTROPY


def _event_time(decoded: dict, fallback: float) -> float:
    raw = decoded.get("event.start") or decoded.get("@timestamp") or ""
    if raw:
        try:
            return datetime.fromisoformat(str(raw).replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    return fallback


def _external(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global


@lru_cache(maxsize=8)
def _parse_beacon_ignore(raw: str) -> tuple[frozenset[str], frozenset[str], tuple]:
    """(bare program names, full program paths as exe_key, networks). Entries
    are comma or newline separated; a full path may hold spaces."""
    names, paths, nets = set(), set(), []
    for item in re.split(r"[,\n]+", raw):
        item = item.strip().lower()
        if not item:
            continue
        if "/" in item or "\\" in item:  # a CIDR or a full path (which may hold spaces)
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                paths.add(exe_key(item))
            continue
        for word in item.split():
            try:
                nets.append(ipaddress.ip_network(word, strict=False))
            except ValueError:
                names.add(_base(word))
    return frozenset(names), frozenset(paths), tuple(nets)


async def _beacon_ignore() -> tuple[frozenset[str], frozenset[str], tuple]:
    """(program names, program paths, networks) from the behavior_beacon_ignore
    setting; parsed once per value, not on every connection."""
    return _parse_beacon_ignore(str(await get_setting("behavior_beacon_ignore", "") or ""))


@lru_cache(maxsize=8)
def _parse_domains(raw: str) -> tuple[str, ...]:
    return tuple(d.strip().lower().strip(".") for d in re.split(r"[,\s]+", raw) if d.strip(". "))


def _path_of(proc: str, exe: str) -> str:
    """The program's full path when the telemetry has one, else ""."""
    exe = exe.strip()
    if exe:
        return exe
    return proc if ("/" in proc or "\\" in proc) else ""


async def _setting_int(key: str, default: int) -> int:
    try:
        return int(await get_setting(key, str(default)) or default)
    except (TypeError, ValueError):
        return default


class Behavior:
    """Per-event detectors; `emit` takes (event, fields) findings to push."""

    def __init__(self, redis, now=time.time):
        self.r = redis
        self.now = now

    async def mark_seen(self, agent: str) -> None:
        """Start the host's learning clock at its first telemetry (one cheap SET NX per event)."""
        await self.r.set(_k("host", agent, "first"), str(self.now()), nx=True, ex=BASELINE_TTL)

    async def learning(self, agent: str) -> bool:
        """Whether the host is still learning; read only when something new turned up."""
        key = _k("host", agent, "first")
        now = self.now()
        first = float(await self.r.get(key) or now)
        await self.r.expire(key, BASELINE_TTL)
        return now - first < await _setting_int("behavior_learning_hours", DEFAULT_LEARNING_HOURS) * 3600

    async def _first_seen(self, agent: str, group: str, kind: str, value: str) -> tuple[bool, int]:
        """(new on this host, hosts of the group that saw it, this one included)."""
        host_key, fleet_key = _k(kind, agent), _k(kind + "fleet", group, value)
        await self.r.sadd(fleet_key, agent)
        await self.r.expire(fleet_key, BASELINE_TTL)
        fleet = int(await self.r.scard(fleet_key))
        if await self.r.sismember(host_key, value):
            return False, fleet
        if int(await self.r.scard(host_key)) >= MAX_HOST_SET:
            return False, fleet
        await self.r.sadd(host_key, value)
        await self.r.expire(host_key, BASELINE_TTL)
        return True, fleet

    async def process(self, agent: str, group: str, decoded: dict) -> list[tuple[str, dict]]:
        image = str(decoded.get("Image") or decoded.get("process.executable") or "").strip()
        parent = str(decoded.get("ParentImage") or decoded.get("process.parent.name") or "").strip()
        if not image:
            return []
        await self.mark_seen(agent)
        out = []
        if parent:
            pair = f"{_base(parent)}>{_base(image)}"
            new, fleet = await self._first_seen(agent, group, "pc", pair)
            if new and fleet <= RARE_FLEET and not await self.learning(agent):
                out.append(("behavior_rare_parent_child", {
                    "parent": parent, "image": image, "pair": pair, "fleet_hosts": fleet,
                    "command_line": decoded.get("CommandLine") or decoded.get("process.command_line") or ""}))
        if user_writable(image):
            new, fleet = await self._first_seen(agent, group, "exe", exe_key(image))
            if new and fleet <= 1 and not await self.learning(agent):
                out.append(("behavior_new_rare_executable", {
                    "image": image, "parent": parent, "fleet_hosts": fleet}))
        return out

    async def program(self, agent: str, group: str, decoded: dict) -> list[tuple[str, dict]]:
        sha = str(decoded.get("file.hash.sha256") or "").strip().lower()
        path = str(decoded.get("file.path") or "").strip()
        signature = str(decoded.get("file.code_signature.status") or "").strip().lower()
        if len(sha) != 64 or not path:
            return []
        await self.mark_seen(agent)
        new, fleet = await self._first_seen(agent, group, "sha", sha)
        if (not new or fleet > 1 or signature in TRUSTED_SIGNATURES or user_writable(path)
                or await self.learning(agent)):
            return []
        return [("behavior_rare_program_hash", {
            "image": path, "sha256": sha, "signature": signature or "unknown",
            "signer": decoded.get("file.code_signature.subject_name") or "", "fleet_hosts": fleet})]

    async def listen(self, agent: str, group: str, decoded: dict) -> list[tuple[str, dict]]:
        proc = str(decoded.get("process.name") or "").strip()
        addr = str(decoded.get("destination.address") or "")
        try:
            port = int(decoded.get("destination.port") or 0)
        except (TypeError, ValueError):
            return []
        if port <= 0 or not proc or _base(proc) in AGENT_PROGRAMS:
            return []
        try:
            if ipaddress.ip_address(addr).is_loopback:
                return []  # reachable from this host only
        except ValueError:
            pass
        await self.mark_seen(agent)
        slot = str(port) if port < EPHEMERAL_FROM else f"{EPHEMERAL_FROM}+"
        new, fleet = await self._first_seen(agent, group, "ls", f"{_base(proc)}|{slot}")
        if new and fleet <= RARE_FLEET and not await self.learning(agent):
            return [("behavior_new_listener", {"image": proc, "port": port, "address": addr, "fleet_hosts": fleet})]
        return []

    async def network(self, agent: str, group: str, log_type: str, decoded: dict,
                      received: float, raw: str = "") -> list[tuple[str, dict]]:
        conn = outbound_connection(log_type, decoded, raw)
        if conn is None:
            return []
        dst, port_n, proc = conn
        if port_n in NOISY_PORTS or not _external(dst):
            return []
        await self.mark_seen(agent)
        path = _path_of(proc, str(decoded.get("process.executable") or ""))
        image = path or proc
        writable = bool(path) and user_writable(path)
        names, paths, nets = await _beacon_ignore()
        named = _base(proc) in names or (path and _base(path) in names)
        if (path and exe_key(path) in paths) or (named and not writable) \
                or any(ipaddress.ip_address(dst) in n for n in nets):
            return []
        key = _k("bc", agent, f"{image.lower()}|{dst}|{port_n}")
        await self.r.lpush(key, str(_event_time(decoded, received)))
        await self.r.ltrim(key, 0, BEACON_KEEP - 1)
        await self.r.expire(key, BEACON_REPORT_EVERY)
        times = [float(t) for t in await self.r.lrange(key, 0, -1)]
        stats = beacon_stats(times)
        if stats is None:
            return []
        # the host's own timers: what kept a rhythm on this port while it learned,
        # known by full path where there is one
        base_key = _k("bcbase", agent)
        legacy = f"{_base(proc)}|{port_n}"
        timer = f"{exe_key(path)}|{port_n}" if path else legacy
        learning = await self.learning(agent)
        if learning:
            await self.r.sadd(base_key, timer)
            await self.r.expire(base_key, BASELINE_TTL)
        elif await self.r.sismember(base_key, timer):
            return []
        elif timer != legacy and not writable and await self.r.sismember(base_key, legacy):
            # learned by name before paths were kept: a system program keeps it, now by path
            await self.r.sadd(base_key, timer)
            return []
        if not await self.r.set(_k("bcflag", agent, f"{image.lower()}|{dst}|{port_n}"), "1",
                                nx=True, ex=BEACON_REPORT_EVERY):
            return []  # already reported today
        target = f"{dst}|{port_n}"
        fleet_key = _k("bcfleet", group, target)
        await self.r.sadd(fleet_key, agent)
        await self.r.expire(fleet_key, FLEET_TTL)
        fleet = int(await self.r.scard(fleet_key))
        med, jitter = stats
        fields = {"image": image, "destination": dst, "port": port_n, "interval_s": round(med, 1),
                  "jitter": round(jitter, 3), "connections": len(times), "fleet_hosts": fleet}
        spread = 0
        if not learning:  # a timer this host did not have while it learned: new on it
            spread_key = _k("bcspread", group, target)
            await self.r.sadd(spread_key, agent)
            await self.r.expire(spread_key, FLEET_TTL)
            spread = int(await self.r.scard(spread_key))
        if fleet <= BEACON_FLEET_MAX or writable:
            return [("behavior_beaconing", fields)]
        # many hosts call it on a timer: an update or monitoring service, unless
        # the hosts picked it up after they learned, which is how an implant spreads
        if spread > BEACON_FLEET_MAX and await self.r.set(_k("bcspreadflag", group, target), "1",
                                                           nx=True, ex=BEACON_REPORT_EVERY):
            return [("behavior_beaconing_spread", {**fields, "fleet_hosts": spread})]
        return []

    async def dns(self, agent: str, group: str, log_type: str, decoded: dict,
                  received: float) -> list[tuple[str, dict]]:
        name = str(decoded.get("dns.question.name") or "").strip().lower().rstrip(".")
        proc = str(decoded.get("process.executable") or decoded.get("process.name")
                   or decoded.get("Image") or "").strip()
        if not name or _base(proc) in AGENT_PROGRAMS:
            return []
        reg = registered_domain(name)
        if not reg or name == reg or not random_looking(name[:-len(reg) - 1]):
            return []
        ignore = _parse_domains(str(await get_setting("behavior_dns_tunnel_ignore", "") or ""))
        if any(reg == d or reg.endswith("." + d) or name.endswith("." + d) for d in ignore):
            return []
        await self.mark_seen(agent)
        bucket = int(_event_time(decoded, received) // DNS_TUNNEL_WINDOW)
        key = _k("dt", agent, reg, bucket)
        if int(await self.r.scard(key)) < DNS_TUNNEL_KEEP:
            await self.r.sadd(key, name)
            await self.r.expire(key, 2 * DNS_TUNNEL_WINDOW)
        count = int(await self.r.scard(key))
        if count < DNS_TUNNEL_MIN_NAMES:
            return []
        base_key = _k("dtbase", agent)
        if await self.learning(agent):
            await self.r.sadd(base_key, reg)
            await self.r.expire(base_key, BASELINE_TTL)
        elif await self.r.sismember(base_key, reg):
            return []  # the host's own lookups (antivirus, CDN) while it learned
        if not await self.r.set(_k("dtflag", agent, reg), "1", nx=True, ex=BEACON_REPORT_EVERY):
            return []
        return [("behavior_dns_tunnel", {"image": proc, "domain": reg, "unique_names": count,
                                         "query": name[:253]})]


def outbound_connection(log_type: str, decoded: dict, raw: str = "") -> tuple[str, int, str] | None:
    """(destination, port, program) of an outbound connection line, or None
    (inbound, not a connection, or incomplete). Shared with UEBA host features."""
    if log_type not in NETWORK_TYPES:
        return None
    if log_type == "windows_etw_network" and str(decoded.get("Initiated", "true")).lower() != "true":
        return None  # inbound: the remote side picks the rhythm
    if log_type == "linux_network_snapshot":
        dst, port, proc = _ss_peer(raw)
    else:
        dst = str(decoded.get("destination.ip") or decoded.get("destination.address") or "")
        port = str(decoded.get("destination.port") or "")
        proc = str(decoded.get("process.name") or decoded.get("Image") or "")
    try:
        port_n = int(port)
    except ValueError:
        return None
    if not dst or not proc or _base(proc) in AGENT_PROGRAMS:
        return None
    return dst, port_n, proc


def external(ip: str) -> bool:
    return _external(ip)


def _ss_peer(raw: str) -> tuple[str, str, str]:
    """Peer address, port and process of an `ss -tunapH` line (the snapshot
    fallback's decoder keeps no fields): netid state recv-q send-q local peer process."""
    cols = raw.split()
    if len(cols) < 6 or ":" not in cols[5]:
        return "", "", ""
    peer, port = cols[5].rsplit(":", 1)
    peer = peer.strip("[]").split("%", 1)[0]
    proc = ""
    rest = " ".join(cols[6:])
    if '(("' in rest:
        proc = rest.split('(("', 1)[1].split('"', 1)[0]
    return peer, port, proc


async def observe(redis, *, log_type: str, decoded: dict, agent_id, group_id: str, hostname: str,
                  received: float, raw: str = "") -> list[str]:
    """Run the detectors for one event and push their findings; returns the events pushed."""
    is_dns = log_type in DNS_TYPES or (log_type == "windows_sysmon"
                                       and decoded.get("event.action") == "dns_query")
    if not agent_id or not (is_dns or log_type in PROCESS_TYPES | NETWORK_TYPES | LISTEN_TYPES | PROGRAM_TYPES):
        return []
    b = Behavior(redis)
    agent, group = str(agent_id), group_id or "default"
    if log_type in PROCESS_TYPES:
        found = await b.process(agent, group, decoded)
    elif log_type in PROGRAM_TYPES:
        found = await b.program(agent, group, decoded)
    elif log_type in LISTEN_TYPES:
        found = await b.listen(agent, group, decoded)
    elif is_dns:
        found = await b.dns(agent, group, log_type, decoded, received)
    else:
        found = await b.network(agent, group, log_type, decoded, received, raw)
    for event, fields in found:
        await redis.xadd(REDIS_STREAM_KEY, {
            "agent_id": agent, "group_id": group, "hostname": hostname or "unknown", "log_type": LOG_TYPE,
            "raw_message": line(event, **fields),
            "received_at": datetime.fromtimestamp(received, timezone.utc).isoformat(),
            "location": "siem"})
        log.info("behavior_finding", finding=event, agent_id=agent, **{k: v for k, v in fields.items()
                                                                     if k in ("pair", "image", "destination", "domain")})
    return [e for e, _ in found]
