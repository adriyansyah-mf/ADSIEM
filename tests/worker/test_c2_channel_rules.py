# tests/worker/test_c2_channel_rules.py
"""C2 over legitimate services and DNS-over-HTTPS, from the DNS and connection
lines Linux and Windows agents send, through the shipped decoders and rules
(rules/net_c2_service_dns_non_browser.yaml, rules/net_doh_non_browser.yaml)."""
import asyncio
import glob
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest
import yaml
from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")
SERVICE = "Program Other Than A Browser Resolved A Service Abused For C2"
DOH = "Program Other Than A Browser Used A DNS-over-HTTPS Resolver"


def _read(path):
    with open(path) as fh:
        return fh.read()


@pytest.fixture(scope="module")
def engines():
    def load(pattern):
        return [_read(f) for f in sorted(glob.glob(os.path.join(ROOT, pattern)))]

    dec = DecoderEngine()
    dec.load_from_yaml_list(sorted(load("decoders/*.yaml"), key=lambda c: yaml.safe_load(c).get("priority", 100)))
    sig = SigmaEngine()
    sig.load_from_yaml_list(load("rules/*.yaml"))
    assert not sig.load_errors, sig.load_errors
    return dec, sig


def titles(engines, decoder, log_type, raw):
    dec, sig = engines
    decoded, name = dec.decode_named(log_type, raw)
    assert name == decoder, (name, raw)
    return {m["title"] for m in asyncio.run(sig.evaluate(dict(decoded, raw_message=raw, log_type=log_type)))}


def q(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def win_dns(image, name):
    return (f'EventID=22 Channel="ETW" Provider="Microsoft-Windows-DNS-Client" Image={q(image)} ProcessId="4242" '
            f'User="PC01\\alice" QueryName={q(name)} QueryType="1" QueryStatus="0" QueryResults="1.2.3.4;"')


def lin_dns(comm, name):
    return (f"ts=2026-12-19T10:00:00Z pid=50 tgid=50 uid=1000 gid=1000 comm={comm} action=dns_query proto=udp "
            f"direction=outbound src=10.0.0.5 dport=53 dst=10.0.0.1 lport=40000 host={name} private_dst=true")


def win_conn(image, ip, port=443):
    return (f'EventID=3 Channel="ETW" Provider="Microsoft-Windows-Kernel-Network" Image={q(image)} ProcessId="4242" '
            f'User="PC01\\alice" Protocol="tcp" Initiated="true" SourceIp="10.0.0.5" SourcePort="50000" '
            f'DestinationIp="{ip}" DestinationPort="{port}" DestinationIsIpv6="false"')


def lin_conn(comm, ip, port=443):
    return (f"ts=2026-12-19T10:00:00Z pid=50 tgid=50 uid=1000 gid=1000 comm={comm} action=network_connect proto=tcp "
            f"direction=outbound src=10.0.0.5 dport={port} dst={ip} lport=40000 host= private_dst=false")


@pytest.mark.parametrize("image,name", [
    ("C:\\Users\\a\\AppData\\Roaming\\update.exe", "api.telegram.org"),
    ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "discord.com"),
    ("C:\\Windows\\System32\\rundll32.exe", "abcd-1-2-3-4.ngrok-free.app"),
    ("C:\\ProgramData\\svc.exe", "random-words-here.trycloudflare.com"),
    ("C:\\Users\\a\\Downloads\\invoice.exe", "myhome.duckdns.org"),
    ("C:\\Windows\\System32\\cmd.exe", "c59f2kq.oast.fun"),
])
def test_windows_non_browser_c2_service_lookups_fire(engines, image, name):
    assert SERVICE in titles(engines, "win_etw_dns_query", "windows_etw_dns", win_dns(image, name))


@pytest.mark.parametrize("comm,name", [
    ("python3", "api.telegram.org"),
    ("kworkerd", "x.duckdns.org"),
    ("curl", "pastebin.com"),
])
def test_linux_non_browser_c2_service_lookups_fire(engines, comm, name):
    assert SERVICE in titles(engines, "linux_dns_query", "linux_dns_query", lin_dns(comm, name))


@pytest.mark.parametrize("image,name", [
    ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "discord.com"),
    ("C:\\Users\\a\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe", "api.telegram.org"),
    ("C:\\Users\\a\\AppData\\Local\\Discord\\app-1.0.9001\\Discord.exe", "discord.com"),
    ("C:\\Users\\a\\AppData\\Roaming\\update.exe", "www.microsoft.com"),
])
def test_browsers_their_apps_and_ordinary_names_stay_quiet(engines, image, name):
    assert SERVICE not in titles(engines, "win_etw_dns_query", "windows_etw_dns", win_dns(image, name))


def test_linux_browsers_stay_quiet(engines):
    assert SERVICE not in titles(engines, "linux_dns_query", "linux_dns_query", lin_dns("firefox", "discord.com"))


@pytest.mark.parametrize("decoder,log_type,raw", [
    ("win_etw_dns_query", "windows_etw_dns", win_dns("C:\\Users\\a\\AppData\\Local\\Temp\\x.exe", "dns.google")),
    ("win_etw_dns_query", "windows_etw_dns", win_dns("C:\\ProgramData\\svchost.exe", "cloudflare-dns.com")),
    ("win_etw_network_connection", "windows_etw_network", win_conn("C:\\ProgramData\\beacon.exe", "1.1.1.1")),
    ("win_etw_network_connection", "windows_etw_network", win_conn("C:\\Windows\\System32\\rundll32.exe",
                                                                    "8.8.8.8")),
    ("linux_dns_query", "linux_dns_query", lin_dns("implant", "dns.quad9.net")),
    ("linux_network_connect", "linux_network_connect", lin_conn("beacon", "9.9.9.9")),
])
def test_non_browser_doh_fires(engines, decoder, log_type, raw):
    assert DOH in titles(engines, decoder, log_type, raw)


@pytest.mark.parametrize("decoder,log_type,raw", [
    ("win_etw_network_connection", "windows_etw_network",
     win_conn("C:\\Program Files\\Mozilla Firefox\\firefox.exe", "1.1.1.1")),
    ("win_etw_network_connection", "windows_etw_network", win_conn("C:\\Windows\\System32\\svchost.exe", "8.8.8.8")),
    ("win_etw_network_connection", "windows_etw_network", win_conn("C:\\ProgramData\\beacon.exe", "8.8.8.8", 53)),
    ("win_etw_network_connection", "windows_etw_network", win_conn("C:\\ProgramData\\beacon.exe", "52.84.1.1")),
    ("linux_network_connect", "linux_network_connect", lin_conn("systemd-resolve", "1.1.1.1")),
    ("linux_dns_query", "linux_dns_query", lin_dns("chrome", "dns.google")),
])
def test_browsers_os_resolver_and_plain_dns_stay_quiet(engines, decoder, log_type, raw):
    assert DOH not in titles(engines, decoder, log_type, raw)
