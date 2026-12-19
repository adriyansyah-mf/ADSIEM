# tests/worker/test_behavior.py
"""Host behaviour baselines (worker/worker/behavior.py): rare parent → child,
new rare executable and beaconing from Linux and Windows telemetry, and the
siem_behavior decoder and rules they feed."""
import asyncio
import glob
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest  # noqa: E402
import yaml  # noqa: E402

from worker import behavior  # noqa: E402
from worker.decoder_engine import DecoderEngine  # noqa: E402
from worker.sigma_engine import SigmaEngine  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "../..")
HOUR = 3600


class FakeRedis:
    def __init__(self):
        self.kv, self.sets, self.lists, self.stream = {}, {}, {}, []

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.kv:
            return None
        self.kv[key] = value
        return True

    async def get(self, key):
        return self.kv.get(key)

    async def expire(self, key, seconds):
        return True

    async def sadd(self, key, member):
        self.sets.setdefault(key, set()).add(member)

    async def scard(self, key):
        return len(self.sets.get(key, ()))

    async def sismember(self, key, member):
        return member in self.sets.get(key, ())

    async def lpush(self, key, value):
        self.lists.setdefault(key, []).insert(0, value)

    async def ltrim(self, key, start, end):
        self.lists[key] = self.lists.get(key, [])[start:end + 1]

    async def lrange(self, key, start, end):
        items = self.lists.get(key, [])
        return items[start:] if end == -1 else items[start:end + 1]

    async def xadd(self, stream, data):
        self.stream.append(data)


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture(autouse=True)
def default_settings(monkeypatch):
    async def get_setting(key, default=""):
        return default
    monkeypatch.setattr(behavior, "get_setting", get_setting)


def run(coro):
    return asyncio.run(coro)


def proc(parent, image, cmd=""):
    return {"Image": image, "ParentImage": parent, "CommandLine": cmd}


def test_rare_parent_child_after_learning_only():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    # learning: a never-seen pair is only remembered
    assert run(b.process("h1", "blue", proc("/usr/sbin/nginx", "/usr/sbin/nginx"))) == []
    assert run(b.process("h1", "blue", proc("C:\\Windows\\explorer.exe", "C:\\Program Files\\x\\a.exe"))) == []
    clock.t += 73 * HOUR
    found = run(b.process("h1", "blue", proc("/usr/sbin/nginx", "/bin/sh", "sh -c id")))
    assert found == [("behavior_rare_parent_child", {"parent": "/usr/sbin/nginx", "image": "/bin/sh",
                                                     "pair": "nginx>sh", "fleet_hosts": 1,
                                                     "command_line": "sh -c id"})]
    assert run(b.process("h1", "blue", proc("/usr/sbin/nginx", "/bin/sh"))) == []  # seen now
    # a pair many hosts run is normal, even when new to this host
    for h in ("h2", "h3"):
        run(b.process(h, "blue", proc("/usr/lib/systemd/systemd", "/usr/bin/cron")))
    assert run(b.process("h1", "blue", proc("/usr/lib/systemd/systemd", "/usr/bin/cron"))) == []
    # Windows paths compare by file name, case-insensitively
    found = run(b.process("h1", "blue", proc("C:\\Program Files\\Microsoft Office\\WINWORD.EXE",
                                              "C:\\Windows\\System32\\cmd.exe")))
    assert found[0][1]["pair"] == "winword.exe>cmd.exe"


def test_new_rare_executable_only_from_user_writable_folders():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    run(b.process("h1", "blue", proc("/bin/bash", "/usr/bin/ls")))  # starts the learning clock
    clock.t += 73 * HOUR
    found = run(b.process("h1", "blue", proc("/bin/bash", "/tmp/.x/kworkerd")))
    assert ("behavior_new_rare_executable",
            {"image": "/tmp/.x/kworkerd", "parent": "/bin/bash", "fleet_hosts": 1}) in found
    win = run(b.process("h1", "blue", proc("C:\\Windows\\explorer.exe",
                                            "C:\\Users\\a\\Downloads\\invoice.exe")))
    assert any(e == "behavior_new_rare_executable" for e, _ in win)
    assert not any(e == "behavior_new_rare_executable"
                   for e, _ in run(b.process("h1", "blue", proc("/bin/bash", "/usr/local/bin/tool"))))
    # a program another host already runs from the same place is not rare
    run(b.process("h2", "blue", proc("/bin/bash", "/home/dev/bin/build.sh")))
    assert not any(e == "behavior_new_rare_executable"
                   for e, _ in run(b.process("h1", "blue", proc("/bin/bash", "/home/dev/bin/build.sh"))))


def connect(dst, port="443", comm="update", exe=None):
    ev = {"destination.address": dst, "destination.port": port, "process.name": comm}
    if exe:
        ev["process.executable"] = exe
    return ev


def beacon(b, host, dst, gaps, start=1_800_000_000.0, log_type="linux_network_connect", port="443", comm="implant",
           exe=None, group="blue"):
    t, found = start, []
    for g in [0] + gaps:
        t += g
        found += run(b.network(host, group, log_type, connect(dst, port, comm, exe), t))
    return found


def test_beaconing_steady_rhythm_reported_once():
    b = behavior.Behavior(FakeRedis())
    gaps = [60, 61, 59, 60, 62, 58, 60, 61, 60]
    found = beacon(b, "h1", "45.33.32.156", gaps)
    assert len(found) == 1
    event, fields = found[0]
    assert event == "behavior_beaconing" and fields["destination"] == "45.33.32.156" and fields["port"] == 443
    assert 59 <= fields["interval_s"] <= 61 and fields["jitter"] <= 0.05 and fields["image"] == "implant"
    assert beacon(b, "h1", "45.33.32.156", [60] * 5, start=1_800_001_000.0) == []  # once a day


@pytest.mark.parametrize("dst,port,gaps", [
    ("45.33.32.156", "443", [5, 300, 12, 900, 40, 61, 2000, 33, 80]),  # irregular: a person browsing
    ("45.33.32.156", "443", [2, 2, 2, 2, 2, 2, 2, 2, 2]),              # faster than 10 s: a burst
    ("10.0.0.5", "443", [60] * 9),                                     # internal destination
    ("8.8.8.8", "53", [60] * 9),                                       # DNS is periodic by design
])
def test_not_beaconing(dst, port, gaps):
    assert beacon(behavior.Behavior(FakeRedis()), "h1", dst, gaps, port=port) == []


def test_a_destination_many_hosts_call_on_a_timer_is_a_fleet_service():
    b = behavior.Behavior(FakeRedis())
    results = [beacon(b, f"h{i}", "52.84.1.1", [300] * 9, comm="updater") for i in range(5)]
    assert [len(r) for r in results] == [1, 1, 1, 0, 0]


def test_windows_and_snapshot_telemetry():
    b = behavior.Behavior(FakeRedis())
    t, found = 1_800_000_000.0, []
    for _ in range(10):
        t += 120
        found += run(b.network("w1", "blue", "windows_etw_network",
                               {"destination.ip": "45.33.32.156", "destination.port": "8443",
                                "Image": "C:\\Users\\a\\AppData\\Roaming\\svc.exe", "Initiated": "true"}, t))
    assert len(found) == 1 and found[0][1]["image"].endswith("svc.exe")
    inbound = {"destination.ip": "45.33.32.156", "destination.port": "3389", "Image": "svchost.exe", "Initiated": "false"}
    assert run(b.network("w1", "blue", "windows_etw_network", inbound, t)) == []
    raw = 'tcp ESTAB 0 0 10.0.0.5:51000 [2606:4700:4700::1111]:443 users:(("beacon",pid=777,fd=3))'
    assert behavior._ss_peer(raw) == ("2606:4700:4700::1111", "443", "beacon")
    found = []
    for i in range(10):
        found += run(b.network("l1", "blue", "linux_network_snapshot", {}, 1_800_000_000.0 + 600 * i, raw))
    assert found and found[0][1]["destination"] == "2606:4700:4700::1111"


def test_the_agents_own_connections_are_ignored():
    b = behavior.Behavior(FakeRedis())
    assert beacon(b, "h1", "45.33.32.156", [5] * 3 + [30] * 9, comm="siem-agent") == []
    assert behavior.outbound_connection("windows_etw_network", {
        "Initiated": "true", "destination.ip": "45.33.32.156", "destination.port": "443",
        "Image": "C:\\Program Files\\SIEMAgent\\siem-agent.exe"}) is None


def test_event_time_is_preferred_over_arrival():
    b = behavior.Behavior(FakeRedis())
    found = []
    for i in range(10):  # all arrive at once (a spilled batch) but happened a minute apart
        ev = {**connect("45.33.32.156"), "event.start": f"2026-11-13T08:{i:02d}:00.000000Z"}
        found += run(b.network("h1", "blue", "linux_network_connect", ev, 1_800_000_000.0))
    assert len(found) == 1 and found[0][1]["interval_s"] == 60.0


def test_observe_pushes_stream_lines_and_ignores_other_types():
    r = FakeRedis()
    events = run(behavior.observe(r, log_type="syslog", decoded={}, agent_id="a", group_id="blue",
                                  hostname="h", received=0.0))
    assert events == [] and r.stream == []
    t = 1_800_000_000.0
    for i in range(10):
        run(behavior.observe(r, log_type="linux_network_connect", decoded=connect("45.33.32.156"),
                             agent_id="a", group_id="blue", hostname="web-01", received=t + 60 * i))
    assert len(r.stream) == 1
    entry = r.stream[0]
    assert entry["log_type"] == "siem_behavior" and entry["hostname"] == "web-01"
    assert entry["raw_message"].startswith("event=behavior_beaconing image=update destination=45.33.32.156 port=443")



@pytest.mark.parametrize("a,b", [
    # one installer, unpacked to a new GUID / random folder each run
    ("C:\\Users\\a\\AppData\\Local\\Temp\\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}\\setup.exe",
     "C:\\Users\\a\\AppData\\Local\\Temp\\{9B1DEB4D-3B7D-4BAD-9BDD-2B0D7B3DCB6D}\\setup.exe"),
    ("C:\\Users\\a\\AppData\\Local\\Temp\\nsa1B2C.tmp\\installer.exe",
     "C:\\Users\\a\\AppData\\Local\\Temp\\nsq9Z8Y.tmp\\installer.exe"),
    ("/tmp/tmpk2j3h4/run.sh", "/tmp/tmpz9y8x7/run.sh"),
    ("/tmp/go-build123/b001/exe/main", "/tmp/go-build98765/b042/exe/main"),
    # an app that updates into a versioned folder
    ("C:\\Users\\a\\AppData\\Local\\Discord\\app-1.0.9001\\Discord.exe",
     "C:\\Users\\a\\AppData\\Local\\Discord\\app-1.0.9002\\Discord.exe"),
])
def test_exe_key_folds_folders_that_change_every_run(a, b):
    assert behavior.exe_key(a) == behavior.exe_key(b)


@pytest.mark.parametrize("a,b", [
    ("/tmp/.x/kworkerd", "/tmp/.x/kworker"),                                  # the file name is kept
    ("C:\\Users\\a\\Downloads\\invoice.exe", "C:\\Users\\a\\Downloads\\invoice2.exe"),
    ("/tmp/a/x", "/dev/shm/a/x"),
])
def test_exe_key_keeps_different_programs_apart(a, b):
    assert behavior.exe_key(a) != behavior.exe_key(b)


def test_an_installer_in_a_new_temp_folder_is_not_new_every_run():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    tmp = "C:\\Users\\a\\AppData\\Local\\Temp\\{%s}\\setup.exe"
    run(b.process("h1", "blue", proc("C:\\Windows\\explorer.exe", tmp % "3F2504E0-4F89-11D3-9A0C-0305E82C3301")))
    clock.t += 73 * HOUR
    again = run(b.process("h1", "blue", proc("C:\\Windows\\explorer.exe", tmp % "9B1DEB4D-3B7D-4BAD-9BDD-2B0D7B3DCB6D")))
    assert not any(e == "behavior_new_rare_executable" for e, _ in again)
    other = run(b.process("h1", "blue", proc("C:\\Windows\\explorer.exe",
                                             (tmp % "9B1DEB4D-3B7D-4BAD-9BDD-2B0D7B3DCB6D").replace("setup", "x"))))
    assert any(e == "behavior_new_rare_executable" for e, _ in other)


def test_a_timer_the_host_kept_while_learning_is_not_beaconing_later():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    # learning: the backup job's rhythm is still reported (an implant may predate the agent) and remembered
    assert len(beacon(b, "h1", "52.84.1.1", [300] * 9, start=clock.t, comm="restic")) == 1
    clock.t += 4 * 24 * HOUR
    # days later the same job calls another address of its cloud service: quiet
    assert beacon(b, "h1", "52.84.9.9", [300] * 9, start=clock.t, comm="restic") == []
    # a program that never kept a rhythm while learning is still reported
    assert len(beacon(b, "h1", "45.33.32.156", [60] * 9, start=clock.t, comm="implant")) == 1
    # on another port the timer is a different thing
    assert len(beacon(b, "h1", "52.84.1.1", [300] * 9, start=clock.t, comm="restic", port="8443")) == 1


def test_beacon_ignore_setting(monkeypatch):
    async def get_setting(key, default=""):
        return "telegraf, 52.84.0.0/16\n45.33.40.7" if key == "behavior_beacon_ignore" else default
    monkeypatch.setattr(behavior, "get_setting", get_setting)
    # (documentation ranges like 203.0.113.0/24 are not external, so real ones here)
    b = behavior.Behavior(FakeRedis())
    assert beacon(b, "h1", "45.33.32.156", [60] * 9, comm="/usr/bin/telegraf") == []
    assert beacon(b, "h1", "52.84.1.1", [60] * 9, comm="implant") == []
    assert beacon(b, "h1", "45.33.40.7", [60] * 9, comm="implant") == []
    assert len(beacon(b, "h1", "45.33.40.8", [60] * 9, comm="implant")) == 1


def bind(comm, port, addr="0.0.0.0"):
    return {"process.name": comm, "destination.port": str(port), "destination.address": addr}


def test_new_listener_after_learning_only():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    # learning: the host's own services and UDP clients are remembered
    for comm, port in (("sshd", 22), ("nginx", 443), ("chronyd", 123), ("dhclient", 68), ("node", 41000)):
        assert run(b.listen("h1", "blue", bind(comm, port))) == []
    clock.t += 73 * HOUR
    found = run(b.listen("h1", "blue", bind("nc", 4444)))
    assert found == [("behavior_new_listener", {"image": "nc", "port": 4444, "address": "0.0.0.0", "fleet_hosts": 1})]
    assert run(b.listen("h1", "blue", bind("nc", 4444))) == []                  # once
    assert run(b.listen("h1", "blue", bind("nginx", 443))) == []                 # its own service
    assert run(b.listen("h1", "blue", bind("node", 53122))) == []                # ephemeral range is one slot
    assert run(b.listen("h1", "blue", bind("nginx", 8443)))                      # a new port is new
    assert run(b.listen("h1", "blue", bind("python3", 8000, "127.0.0.1"))) == []  # loopback only
    assert run(b.listen("h1", "blue", bind("python3", 0))) == []                 # the kernel picks the port
    assert run(b.listen("h1", "blue", bind("siem-agent", 9999))) == []


def test_a_listener_many_hosts_of_the_group_run_is_normal():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    for h in ("h1", "h2", "h3"):
        run(b.listen(h, "blue", bind("sshd", 2222)))
    clock.t += 73 * HOUR
    assert run(b.listen("h4", "blue", bind("x", 1))) == []  # starts h4's clock
    clock.t += 73 * HOUR
    assert run(b.listen("h4", "blue", bind("sshd", 2222))) == []
    assert run(b.listen("h4", "blue", bind("backdoor", 31337)))


def test_agent_bind_line_becomes_a_new_listener_alert(engines):
    dec, sig = engines
    r = FakeRedis()
    t = 1_800_000_000.0
    line = ("ts=2026-11-23T10:00:00Z pid=50 tgid=50 uid=33 gid=33 comm={comm} action=network_bind proto=other "
            "direction=inbound src=0.0.0.0 dport=0 dst=0.0.0.0 lport={port} host= private_dst=true")
    decoded, _ = dec.decode_named("linux_network_bind", line.format(comm="sshd", port=22))
    run(behavior.observe(r, log_type="linux_network_bind", decoded=decoded, agent_id="a", group_id="blue",
                         hostname="web-01", received=t))
    decoded, _ = dec.decode_named("linux_network_bind", line.format(comm="nc", port=4444))
    r.kv[behavior._k("host", "a", "first")] = str(time.time() - 100 * HOUR)  # learning is over (observe uses the clock)
    run(behavior.observe(r, log_type="linux_network_bind", decoded=decoded, agent_id="a", group_id="blue",
                         hostname="web-01", received=t))
    assert len(r.stream) == 1
    raw = r.stream[0]["raw_message"]
    finding, name = dec.decode_named("siem_behavior", raw)
    assert name == "siem_behavior" and finding["destination.port"] == "4444"
    fired = {m["title"]: m["level"] for m in asyncio.run(sig.evaluate(dict(finding, raw_message=raw,
                                                                            log_type="siem_behavior")))}
    assert fired.get("New Listening Port On Host") == "medium"


@pytest.fixture(scope="module")
def engines():
    load = lambda p: [open(f).read() for f in sorted(glob.glob(os.path.join(ROOT, p)))]  # noqa: E731
    dec = DecoderEngine()
    dec.load_from_yaml_list(sorted(load("decoders/*.yaml"), key=lambda c: yaml.safe_load(c).get("priority", 100)))
    sig = SigmaEngine()
    sig.load_from_yaml_list(load("rules/*.yaml"))
    assert not sig.load_errors, sig.load_errors
    return dec, sig


@pytest.mark.parametrize("event,fields,title", [
    ("behavior_rare_parent_child", {"parent": "/usr/sbin/nginx", "image": "/bin/sh", "pair": "nginx>sh",
                                    "fleet_hosts": 1, "command_line": "sh -c id"},
     "Rare Parent-Child Process On Host"),
    ("behavior_new_rare_executable", {"image": "C:\\Users\\a\\Downloads\\invoice.exe",
                                      "parent": "C:\\Windows\\explorer.exe", "fleet_hosts": 1},
     "New Rare Executable From User-Writable Folder"),
    ("behavior_beaconing", {"image": "implant", "destination": "45.33.32.156", "port": 443, "interval_s": 60.0,
                            "jitter": 0.017, "connections": 10, "fleet_hosts": 1},
     "Periodic Beaconing To External Host"),
])
def test_findings_become_alerts(engines, event, fields, title):
    dec, sig = engines
    raw = behavior.line(event, **fields)
    decoded, name = dec.decode_named("siem_behavior", raw)
    assert name == "siem_behavior" and decoded["event.action"] == event
    fired = {m["title"] for m in asyncio.run(sig.evaluate(dict(decoded, raw_message=raw, log_type="siem_behavior")))}
    assert title in fired


# --- C2 detection gaps -------------------------------------------------------

def learned(r, clock, *hosts):
    """Put hosts past their learning window."""
    for h in hosts:
        r.kv[behavior._k("host", h, "first")] = str(clock.t - 100 * HOUR)


def test_an_implant_spreading_past_the_fleet_limit_raises_one_spread_finding():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    hosts = [f"h{i}" for i in range(6)]
    learned(r, clock, *hosts)
    results = [beacon(b, h, "45.33.32.156", [300] * 9, start=clock.t, comm="svc") for h in hosts]
    assert [len(x) for x in results] == [1, 1, 1, 1, 0, 0]
    event, fields = results[3][0]
    assert event == "behavior_beaconing_spread" and fields["fleet_hosts"] == 4
    assert fields["destination"] == "45.33.32.156" and fields["port"] == 443 and fields["image"] == "svc"
    # once a day per destination: a seventh host the next hour adds nothing
    learned(r, clock, "h6")
    assert beacon(b, "h6", "45.33.32.156", [300] * 9, start=clock.t + HOUR, comm="svc") == []


def test_a_fleet_timer_the_hosts_had_while_learning_never_counts_as_spread():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    hosts = [f"h{i}" for i in range(6)]
    for h in hosts:  # learning: the updater's rhythm is the hosts' own
        beacon(b, h, "52.84.1.1", [300] * 9, start=clock.t, comm="updater")
    clock.t += 4 * 24 * HOUR
    assert [beacon(b, h, "52.84.1.1", [300] * 9, start=clock.t, comm="updater") for h in hosts] == [[]] * 6


def test_a_program_in_a_user_writable_folder_is_never_a_fleet_service():
    b = behavior.Behavior(FakeRedis())
    exe = "C:\\Users\\Public\\svchost.exe"
    results = [beacon(b, f"h{i}", "45.33.32.156", [300] * 9, log_type="windows_etw_network", comm=exe)
               for i in range(5)]
    assert [len(x) for x in results] == [1, 1, 1, 1, 1]
    assert all(x[0][0] == "behavior_beaconing" for x in results)


def test_a_lookalike_name_in_another_folder_is_not_the_hosts_timer():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    real = "C:\\Windows\\System32\\svchost.exe"
    assert len(beacon(b, "w1", "52.84.1.1", [300] * 9, start=clock.t, comm=real)) == 1  # learning
    clock.t += 4 * 24 * HOUR
    assert beacon(b, "w1", "52.84.9.9", [300] * 9, start=clock.t, comm=real) == []
    fake = "C:\\Users\\a\\AppData\\Local\\Temp\\svchost.exe"
    found = beacon(b, "w1", "45.33.32.156", [300] * 9, start=clock.t, comm=fake)
    assert len(found) == 1 and found[0][1]["image"] == fake


def test_linux_lookalike_with_the_same_comm_is_told_apart_by_exe():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    assert len(beacon(b, "l1", "52.84.1.1", [300] * 9, start=clock.t, comm="sshd", exe="/usr/sbin/sshd")) == 1
    clock.t += 4 * 24 * HOUR
    assert beacon(b, "l1", "52.84.9.9", [300] * 9, start=clock.t, comm="sshd", exe="/usr/sbin/sshd") == []
    found = beacon(b, "l1", "45.33.32.156", [300] * 9, start=clock.t, comm="sshd", exe="/dev/shm/sshd")
    assert len(found) == 1 and found[0][1]["image"] == "/dev/shm/sshd"


def test_a_baseline_from_before_paths_were_kept_still_covers_system_programs():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    learned(r, clock, "w1")
    r.sets[behavior._k("bcbase", "w1")] = {"svchost.exe|443"}  # written by the base-name version
    assert beacon(b, "w1", "52.84.9.9", [300] * 9, start=clock.t, comm="C:\\Windows\\System32\\svchost.exe") == []
    assert len(beacon(b, "w1", "45.33.32.156", [300] * 9, start=clock.t,
                      comm="C:\\ProgramData\\svchost.exe")) == 1


def test_beacon_ignore_names_do_not_cover_user_writable_lookalikes(monkeypatch):
    async def get_setting(key, default=""):
        return "telegraf, C:\\Program Files\\Agent\\agent2.exe" if key == "behavior_beacon_ignore" else default
    monkeypatch.setattr(behavior, "get_setting", get_setting)
    b = behavior.Behavior(FakeRedis())
    assert beacon(b, "h1", "45.33.32.156", [60] * 9, comm="telegraf", exe="/usr/bin/telegraf") == []
    assert len(beacon(b, "h2", "45.33.32.156", [60] * 9, comm="telegraf", exe="/tmp/telegraf")) == 1
    assert beacon(b, "w1", "45.33.32.156", [60] * 9, log_type="windows_etw_network",
                  comm="C:\\Program Files\\Agent\\agent2.exe") == []
    assert len(beacon(b, "w2", "45.33.32.156", [60] * 9, log_type="windows_etw_network",
                      comm="C:\\Program Files\\Other\\agent2.exe")) == 1


def cobalt_gaps(sleep, jitter, n, seed=7):
    import random
    rnd = random.Random(seed)
    return [round(sleep * (1 - rnd.random() * jitter), 1) for _ in range(n)]


@pytest.mark.parametrize("gaps", [
    cobalt_gaps(60, 0.8, 16),                                            # Cobalt Strike sleep 60 jitter 80%
    [round(60 * (1 + d), 1) for d in                                     # Mythic-style +/-50%
     (-.5, .4, -.2, .5, .1, -.45, .3, -.1, .45, -.35, .2, 0, -.3, .35, -.05)],
])
def test_jittered_beacons_are_still_beacons(gaps):
    found = beacon(behavior.Behavior(FakeRedis()), "h1", "45.33.32.156", gaps)
    assert len(found) == 1 and found[0][1]["jitter"] > behavior.BEACON_MAX_JITTER


def test_long_sleep_beacons_up_to_six_hours():
    found = beacon(behavior.Behavior(FakeRedis()), "h1", "45.33.32.156", [4 * HOUR + d for d in
                                                                           (0, 60, -30, 10, -60, 30, 0, 20)])
    assert len(found) == 1 and found[0][1]["interval_s"] > 3 * HOUR
    assert beacon(behavior.Behavior(FakeRedis()), "h1", "45.33.32.156", [7 * HOUR] * 9) == []


def test_a_person_browsing_for_a_long_time_is_not_a_jittered_beacon():
    gaps = [5, 300, 12, 900, 40, 61, 2000, 33, 80, 7, 450, 15, 1200, 90, 25, 600]
    assert beacon(behavior.Behavior(FakeRedis()), "h1", "45.33.32.156", gaps) == []


def dns(name, comm="implant"):
    return {"dns.question.name": name, "process.name": comm}


def tunnel_names(domain, n, seed=3):
    import random
    rnd = random.Random(seed)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return ["".join(rnd.choice(alphabet) for _ in range(40)) + "." + domain for _ in range(n)]


def query(b, host, names, log_type="linux_dns_query", comm="implant", group="blue"):
    found = []
    for i, n in enumerate(names):
        found += run(b.dns(host, group, log_type, dns(n, comm), 1_800_000_000.0 + i))
    return found


def test_dns_tunnel_many_random_subdomains_of_one_domain():
    b = behavior.Behavior(FakeRedis())
    found = query(b, "h1", tunnel_names("evil-c2.com", 60))
    assert len(found) == 1
    event, fields = found[0]
    assert event == "behavior_dns_tunnel" and fields["domain"] == "evil-c2.com"
    assert fields["unique_names"] >= behavior.DNS_TUNNEL_MIN_NAMES and fields["image"] == "implant"
    assert query(b, "h1", tunnel_names("evil-c2.com", 60, seed=9)) == []  # once a day


@pytest.mark.parametrize("names", [
    [f"www.site{i}.com" for i in range(80)],                       # many ordinary domains
    [f"img{i}.cdn.example-shop.com" for i in range(80)],           # short, low-entropy labels
    [f"{i}.{i}.168.192.zen.spamhaus.org" for i in range(80)],      # reversed-IP lookups
])
def test_ordinary_lookups_are_not_a_tunnel(names):
    assert query(behavior.Behavior(FakeRedis()), "h1", names) == []


def test_registered_domain():
    assert behavior.registered_domain("a.b.evil-c2.com") == "evil-c2.com"
    assert behavior.registered_domain("x.y.example.co.uk") == "example.co.uk"
    assert behavior.registered_domain("x.evil.com.") == "evil.com"
    assert behavior.registered_domain("localhost") == ""


def test_a_tunnel_lookalike_the_host_had_while_learning_is_quiet_later():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    found = []
    for i, n in enumerate(tunnel_names("avlookup.net", 60)):
        found += run(b.dns("h1", "blue", "linux_dns_query", dns(n, "av"), clock.t + i))
    assert len(found) == 1  # reported while learning (an implant may predate the agent) and remembered
    clock.t += 4 * 24 * HOUR
    later = []
    for i, n in enumerate(tunnel_names("avlookup.net", 60, seed=11)):
        later += run(b.dns("h1", "blue", "linux_dns_query", dns(n, "av"), clock.t + i))
    assert later == []


def test_observe_routes_dns_and_the_findings_become_alerts(engines):
    dec, sig = engines
    r = FakeRedis()
    for i, n in enumerate(tunnel_names("evil-c2.com", 60)):
        run(behavior.observe(r, log_type="windows_etw_dns", agent_id="w", group_id="blue", hostname="pc-01",
                             decoded={"dns.question.name": n, "process.name": "C:\\Users\\a\\x.exe"},
                             received=1_800_000_000.0 + i))
    assert len(r.stream) == 1
    raw = r.stream[0]["raw_message"]
    decoded, name = dec.decode_named("siem_behavior", raw)
    assert name == "siem_behavior" and decoded["dns.registered_domain"] == "evil-c2.com"
    fired = {m["title"] for m in asyncio.run(sig.evaluate(dict(decoded, raw_message=raw, log_type="siem_behavior")))}
    assert "Possible DNS Tunnel: Random Subdomains Of One Domain" in fired


def test_spread_finding_becomes_an_alert(engines):
    dec, sig = engines
    raw = behavior.line("behavior_beaconing_spread", image="svc", destination="45.33.32.156", port=443,
                        interval_s=300.0, jitter=0.0, connections=10, fleet_hosts=4)
    decoded, _ = dec.decode_named("siem_behavior", raw)
    fired = {m["title"]: m["level"] for m in asyncio.run(sig.evaluate(dict(decoded, raw_message=raw,
                                                                            log_type="siem_behavior")))}
    assert fired.get("Beaconing To One External Host Spreading Across Hosts") == "critical"


def test_agent_exe_field_reaches_the_beacon_detector(engines):
    dec, _ = engines
    line = ("ts=2026-12-19T10:{m:02d}:00Z pid=50 tgid=50 uid=0 gid=0 comm=sshd action=network_connect proto=tcp "
            "direction=outbound src=10.0.0.5 dport=443 dst=45.33.32.156 lport=40000 host= private_dst=false "
            'exe="/dev/shm/.x/sshd (deleted)"')
    decoded, name = dec.decode_named("linux_network_connect", line.format(m=0))
    assert name == "linux_network_connect" and decoded["process.executable"] == "/dev/shm/.x/sshd (deleted)"
    b, found = behavior.Behavior(FakeRedis()), []
    for m in range(10):
        decoded, _ = dec.decode_named("linux_network_connect", line.format(m=m))
        found += run(b.network("l1", "blue", "linux_network_connect", decoded, 1_800_000_000.0))
    assert len(found) == 1 and found[0][1]["image"] == "/dev/shm/.x/sshd (deleted)"
