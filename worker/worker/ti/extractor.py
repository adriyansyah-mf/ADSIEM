"""Extract IOC artifacts from unstructured text. Adapted from soc-agent."""
from __future__ import annotations
import ipaddress
import re
from urllib.parse import urlparse
from worker.ti.iocs import IOC, IOCType
from worker.web_domains import plausible_domain

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_IPV6_RE = re.compile(r"\b(?:[A-Fa-f0-9]{1,4}:){2,}[A-Fa-f0-9:]+\b|\b(?:[A-Fa-f0-9]{1,4}:)+::[A-Fa-f0-9:]*\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b")
_URL_RE = re.compile(r"https?://[^\s`'\"<>]+", re.I)
_MD5_RE = re.compile(r"\b[a-fA-F\d]{32}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F\d]{40}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F\d]{64}\b")
_POWERSHELL_RE = re.compile(r"powershell[^\n]{0,40}-(?:enc(?:odedcommand)?|e)\s+[A-Za-z0-9+/=]{16,}", re.I)
_CMDLINE_SUSPICIOUS = re.compile(r"(?:cmd\.exe\s*/c|bash\s+-c|\bcurl\s+|\bwget\s+|certutil\s+-decode|\brundll32\s+|\bregsvr32\s+)", re.I)
_BOGUS_SUFFIXES = (".exe",".dll",".bat",".ps1",".html",".htm",".txt",".log",".conf",".php",".asp",".aspx",".jsp",".js",".css",".json",".xml",".png",".jpg",".jpeg",".gif",".svg",".ico",".woff",".woff2",".db")


def _bogus(d: str) -> bool:
    if ".exe." in d or ".dll." in d or ".bat." in d:
        return True
    return d.endswith(".db")


def _in_path(text: str, start: int) -> bool:
    """The token right after one / or \\ is a path component (/tmp/x.py,
    C:\\a\\b.sh). After two or more that open a token it is a host:
    //cdn.example.com (a protocol-relative URL) or \\\\host.example.com\\share
    (UNC, a common NTLM leak), JSON-escaped or not. A run of separators that
    follows a path part or a drive (System32\\\\chcp.com, C:\\\\x.com) is a
    path JSON doubled the backslashes of, not a host. A URL scheme is not a
    drive: jndi:ldap://evil.com and ftp://evil.com stay hosts."""
    run = start
    while run and text[run - 1] in "/\\":
        run -= 1
    n = start - run
    if not n:
        return False
    if n == 1:
        return True
    if not run:
        return False
    before = text[run - 1]
    if before == ":":  # a drive letter (C:) is one letter that starts a token
        return run >= 2 and text[run - 2].isalpha() and (run == 2 or not text[run - 3].isalnum())
    return before.isalnum() or before in "_-.$~"


def extract_iocs(text: str) -> list[IOC]:
    if not text:
        return []
    findings: dict[tuple, IOC] = {}

    def add(t: IOCType, v: str, ctx: str | None = None) -> None:
        key = (t.value, v.strip())
        findings.setdefault(key, IOC(type=t, value=v.strip(), context=ctx))

    for h in _SHA256_RE.findall(text):
        add(IOCType.hash_sha256, h)
    for h in _SHA1_RE.findall(text):
        add(IOCType.hash_sha1, h)
    for h in _MD5_RE.findall(text):
        add(IOCType.hash_md5, h)

    ip_seen: set[str] = set()
    for raw in set(_IPV6_RE.findall(text)) | set(_IPV4_RE.findall(text)):
        try:
            parsed = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if parsed.is_private or parsed.is_loopback or parsed.is_link_local or parsed.is_reserved:
            continue
        canon = str(parsed)
        if canon in ip_seen:
            continue
        ip_seen.add(canon)
        add(IOCType.ipv4 if parsed.version == 4 else IOCType.ipv6, canon)

    url_hosts: set[str] = set()
    for url in _URL_RE.findall(text):
        add(IOCType.url, url)
        try:
            h = urlparse(url).hostname
            if h:
                url_hosts.add(h.lower())
        except ValueError:
            pass

    for m in _DOMAIN_RE.finditer(text):
        dom, dlow = m.group(0), m.group(0).lower()
        if _bogus(dlow) or dlow in url_hosts or dlow.endswith(_BOGUS_SUFFIXES):
            continue
        if _in_path(text, m.start()):
            continue  # /tmp/x.py, C:\\a\\b.sh; URLs are handled above
        if not plausible_domain(dlow, free_text=True):
            continue  # an event field name (event.action, user.name), a file name, a bad TLD
        add(IOCType.domain, dom)

    for m in _POWERSHELL_RE.findall(text):
        add(IOCType.powershell, m[:4096])

    for line in text.splitlines():
        if _CMDLINE_SUSPICIOUS.search(line):
            add(IOCType.command, line.strip()[:1024])

    return list(findings.values())
