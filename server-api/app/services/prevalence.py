# server-api/app/services/prevalence.py
"""Fleet prevalence of program hashes for the agents' static ML
(agent/internal/reputation): on how many hosts of a group a SHA-256 ran, from
the worker's behaviour baselines (worker/worker/behavior.py, "rare program
hash": program_seen sightings, 90 days). A program that scored malicious, is
unsigned and ran on no other host is quarantined by an agent in ml_action
block, the way cloud protection blocks a file at first sight."""
import re

MAX_HASHES = 100
_SHA = re.compile(r"^[0-9a-f]{64}$")


def fleet_key(group: str, sha: str) -> str:
    """worker.behavior._k("shafleet", group, sha)"""
    return f"siem:bhv:shafleet:{group}:{sha}"


async def fleet_hosts(redis, group: str, hashes: list[str]) -> dict[str, int]:
    """Hosts of the group each well-formed hash ran on (0: none, or never seen)."""
    shas: list[str] = []
    for h in hashes[:MAX_HASHES]:
        h = str(h).strip().lower()
        if _SHA.match(h) and h not in shas:
            shas.append(h)
    if not shas:
        return {}
    pipe = redis.pipeline()
    for s in shas:
        pipe.scard(fleet_key(group, s))
    counts = await pipe.execute()
    return {s: int(c or 0) for s, c in zip(shas, counts)}
