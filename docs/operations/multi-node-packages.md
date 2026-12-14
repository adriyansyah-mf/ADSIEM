# Multi-node: agent package strategy

Status: **PENDING.** The decision waits on the reproducibility result below.
Nobody has run the check yet; no hashes are recorded.

## The question

The multi-node spec (section 3, the `agent_packages` volume row) says
`package-builder` writes the agent packages (.deb, .rpm, Windows zip) and
`server-api` serves them. With several app nodes there is no shared volume. The
spec's working answer: each app node builds its own packages at start from the
same image. That only works if the builds are byte-identical. If they are not
(embedded timestamps, signatures, build paths), nodes would serve different
files for the same version, and the agent self-update hash and signature checks
would fail depending on which node answered.

## Options

1. **Each node rebuilds at start.** No new infrastructure. Requires
   reproducible output.
2. **Object storage.** One build is published to a shared bucket and every node
   serves from it. Needs a separate plan (upload step, serving or redirecting,
   archive handling). Only needed if option 1 fails.

## The test

Run on any Docker host that is not a production node:

```bash
scripts/check-package-reproducible.sh
```

It builds `agent/Dockerfile.packages` twice with `--no-cache` (the same build
as the `package-builder` service), hashes every `siem-agent*` file in
`dist/packages` of each image, prints both lists, and exits 1 if they differ.
Pass the `UPDATE_KEYS` value as the first argument if production builds set one.

Caveat: when the release for the current `agent/VERSION` is complete on GitHub,
`build-packages.sh` serves the downloaded release files and skips the local
build, so identical hashes would only show that the same release was fetched.
Run the check with an unreleased `VERSION` (or with the release unreachable) to
test the local build, which is the case that matters.

## Result

| Build | Hashes |
|-------|--------|
| A | not run |
| B | not run |

Decision: **PENDING**. If identical, record "each node rebuilds at start; no
object storage needed". If different, record the object-storage path and start a
separate plan.

## Single node

Whichever way the result goes, nothing changes for single node: it keeps the
current `agent_packages` volume and `package-builder` service.
