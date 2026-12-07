"""Pure helpers for parsing host-list settings."""


def parse_hostports(value: str, default_port: int) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            raise ValueError("empty host item")
        host, sep, port = item.partition(":")
        host = host.strip()
        if not host:
            raise ValueError(f"missing host in {item!r}")
        out.append((host, int(port.strip()) if sep else default_port))
    return out


def parse_urls(value: str) -> list[str]:
    return [u.strip() for u in value.split(",") if u.strip()]
