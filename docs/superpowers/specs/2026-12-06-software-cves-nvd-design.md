# Vulnerabilities for all installed software (NVD) — design

## Intent
The Vulnerabilities feature finds CVEs only in distro packages (OSV, per
ecosystem) and in the Windows build (MSRC). Software that does not come from
the distro is never checked. That includes third-party Linux packages such as
Zimbra (`zimbra-*` rpms, which are known vulnerable) and every Windows program
in Add/Remove Programs (Chrome, 7-Zip, …), although the agent already reports
those. The user wants **all installed software** checked.

## What exists
- The agent reports `packages[]` in the hygiene snapshot as
  `{name, version, source, source_name}`:
  - `source` is dpkg, apk or rpm on Linux and `windows` for programs read from
    the registry Uninstall keys (DisplayName, DisplayVersion, at most 1000).
  - No vendor, packager or publisher is sent.
- `worker/vuln_scan.py` runs daily (`vuln_scan_hours`). Each host gets **one**
  scan path:
  - Windows host: MSRC fixes by build/UBR only. Its programs are ignored.
  - Linux host: OSV per distro ecosystem, keyed by source package.
  - In both cases `apply()` upserts and resolves rows in
    `host_vulnerabilities (agent_id, cve_id, package)`, then a KEV alert is
    raised for CVEs new on the host.
- `worker/vuln_intel.py` syncs KEV, EPSS and MSRC daily into `cve_intel` and
  `msrc_fixes`. Tables come from `Base.metadata.create_all`; column changes on
  existing tables go in `db/migrate.sql`.
- Platform settings live in `server-api/app/main.py` `_seed_settings`, with a
  secret flag for API keys.

## Goals
- Check every reported software entry that the distro data does not cover
  against NVD:
  - all Windows programs;
  - third-party Linux packages.
- Zimbra on the production mail host must show its CVEs: 8.8.15 Patch 45,
  under the vendor names `zimbra`, `synacor` and `zimbra:zimbra`.
- Findings appear in the same places as today (Vulnerabilities page, Posture →
  Packages, KEV alerts). Their `source` is `nvd`.
- No host data leaves the server for this. NVD is only downloaded; nothing is
  queried per host or per package.

## Non-goals
- Software installed outside a package manager or registry (tarballs in
  `/opt`, containers, language packages such as pip or npm).
- Replacing OSV for distro packages.
- Windows Store/MSIX apps and per-user (HKCU) installs. The agent does not
  report them today.

## Anti-goals
- **Flooding the page with false positives.** Distro packages must never be
  matched against NVD by upstream version, because backports make that
  wrong: for example, Rocky's openssl 1.1.1k is patched but would appear
  vulnerable. A generic name that matches the wrong product is the second
  source of noise. Matches are therefore graded, and weak ones never alert.
- Making the daily scan depend on NVD being reachable. A failed NVD sync
  keeps the last mirror.

## Approaches
1. **Local NVD mirror + automatic name→CPE matching + small override file
   (picked).**
   - Broad coverage on Linux and Windows.
   - Works offline after the first sync, and sends nothing out.
   - Some imprecision on odd names, handled by confidence grading and
     overrides.
2. **Curated product list only.** Accurate, but covers only what is on the
   list. The user asked for all software. Rejected.
3. **Query the NVD keyword search per software name.** Noisy, sends software
   names out, and runs into the rate limit (5 requests/30 s without a key).
   Rejected.
4. **All packages to NVD.** Backport false positives on every distro package.
   Rejected (anti-goal).

## Design

### 1. NVD mirror (`worker/nvd_sync.py`, run from the intel loop)
- Source: NVD CVE API 2.0, `https://services.nvd.nist.gov/rest/json/cves/2.0`.
  - First run: page through everything (`resultsPerPage=2000`, about 170
    pages).
  - After that: incremental by `lastModStartDate`/`lastModEndDate` from the
    last successful sync. Windows are at most 120 days; anything older
    triggers a full re-sync.
- Pacing:
  - Without a key: 6 s between requests, so the first sync takes about 20 min.
  - With setting `nvd_api_key` (secret, new): 0.6 s between requests, sent as
    the `apiKey` header.
  - Retry with backoff on 403/429/5xx and transport errors.
  - Resume from the last completed page if interrupted. Progress is kept in
    Redis.
- Tables (new, `create_all`):
  - `nvd_cves (cve_id PK, cvss float, severity, title text, published,
    last_modified)`.
    - CVSS: v3.1, else v3.0, else v4.0 base score. Severity is derived with
      the existing `severity_of`.
    - `title`: the first sentence of the English description, up to 300
      characters.
  - `nvd_cpe_matches (id PK, cve_id FK→nvd_cves ON DELETE CASCADE, vendor,
    product, version, update, version_start_incl, version_start_excl,
    version_end_incl, version_end_excl)`.
    - Index on `(product)` and on `(cve_id)`.
    - Only `cpeMatch` entries with `vulnerable=true` and part `a`
      (applications).
    - `version`/`update` are the criteria's fields, with `*` and `-` kept as
      given.
    - On update, a CVE's rows are replaced as a whole.
    - Rejected CVEs (`vulnStatus=Rejected`) are deleted.
- Configuration nodes with AND/platform context (for example "app X on OS
  Y"): only the vulnerable application entries are kept, and the platform
  condition is ignored. This is my call. It may over-report rarely, and those
  matches are graded like any other.
- Settings:
  - `vuln_nvd_enabled` (default `true`; only downloads).
  - `nvd_api_key`.
- The sync runs inside `vuln_intel` `sync_once`. Its status goes into the
  intel state (`nvd_status`, `nvd_last_sync`, `nvd_cves`), and the
  Vulnerabilities page's existing intel status line shows it.

### 2. Which software goes to NVD
- **Windows hosts:** every `source=windows` entry with a non-empty version.
  The MSRC build check stays as is.
- **Linux hosts:** a package goes to NVD only when it is **third-party**:
  - it matches an override entry (section 4), or
  - once agents report it (section 6), it is an **rpm** package whose vendor
    is not a known distro vendor.
    - Distro vendors: Rocky, Red Hat, AlmaLinux, CentOS, Fedora/EPEL, Oracle,
      SUSE/openSUSE, Amazon.
    - Matching is case-insensitive and by substring. Substrings err towards
      "distro": a third-party vendor such as "Oracle America" (VirtualBox,
      MySQL) or one containing "amazon" is treated as distro and left out.
    - dpkg and apk stay override-only: their "vendor" is the package
      maintainer, often a person, which says nothing about origin.

  Until agents send a vendor, Linux NVD coverage is override-only. That is
  honest rather than noisy.
- Each scan now runs every path that applies to a host and merges the
  results before `apply()`:
  - Windows: MSRC + NVD.
  - Linux: OSV + NVD.

  `(cve, package)` keys from different paths rarely collide, because NVD rows
  use the software's own name as `package`. When they do, the OSV/MSRC row
  is kept whatever the CVSS.

### 3. Name → CPE matching (`worker/cpe_match.py`, pure functions, unit tested)
- **Product index:** the distinct `(vendor, product)` pairs in
  `nvd_cpe_matches`. These are only products that have CVEs, about 100k
  pairs, so there is no need for the CPE dictionary. The pairs are loaded
  once per scan; match rows are fetched only for the pairs some host's
  software hits (cached for that scan), and everything is released when the
  scan ends.
- **Normalise the software name:**
  - lowercase;
  - drop architecture/edition noise: `(x64)`, `64-bit`, `x86_64`, language
    tags such as `en-us`, and a trailing version that repeats the version
    field;
  - split on non-alphanumerics into tokens;
  - CPE product strings get the same treatment, with `_` as a separator.
- **Candidates:** products whose token sequence appears contiguously in the
  name's tokens (`7-zip` → `7 zip`; `google chrome` → product `chrome`, vendor
  `google`). The longest product match wins. Ties break by vendor evidence.
- **Confidence:**
  - `high`: the vendor's tokens also appear in the name (or, later, the
    publisher), or the entry came from an override.
  - `low`: the product matched without vendor evidence, and the product
    string is at least 5 characters and belongs to a single vendor in the
    index.
  - Anything weaker (a short generic product such as `client` or `server`, or
    a product shared by several vendors with no vendor evidence) is **not
    matched**.
- **Version comparison** (generic, tested):
  - Split into numeric and alphabetic runs and compare piecewise; numbers
    compare numerically.
  - A criteria with a concrete `version` matches equality. If it also has a
    concrete `update`, the host's update must match too (Zimbra `8.8.15` +
    `p45`).
  - A criteria with `version` `*` uses the start/end bounds. If it has no
    bounds, it matches every version.
  - A host version that cannot be parsed is not matched.
- **Row fields:**
  - `source="nvd"`, `package=<software name>`,
    `installed_version=<reported version>`;
  - `fixed_version` = `version_end_excl` when the match came from a range,
    otherwise null;
  - severity, cvss and title from `nvd_cves`;
  - new column `confidence` (`high`/`low`; null for osv/msrc rows), added in
    `db/migrate.sql`.
- **KEV alerts** are raised only for `high` confidence or non-NVD rows.

### 4. Overrides (`worker/worker/cpe_overrides.yaml`, in the repo)
For software whose name or version cannot be derived. Each entry has:
- a package-name regex;
- an optional `version_from` regex that yields `version` and optional
  `update`;
- the CPE `(vendor, product)` list.

An `ignore: true` entry drops packages that only duplicate another entry.
First entries:
- `^zimbra-patch$`:
  - version `8.8.15.1701429424.p45-1.r8` → version `8.8.15`, update `p45`;
  - CPEs `zimbra:collaboration`, `synacor:zimbra_collaboration_suite`,
    `zimbra:zimbra`.
- `^zimbra-core$` with the same CPEs, using only the leading `x.y.z` (no
  update). Used only when `zimbra-patch` is absent.
- `^zimbra-`: `ignore` (component packages: their versions are not Zimbra's).

Override matches are always `high`. The same CVE reached through two CPE
names for one package is stored once.

### 5. UI
- The Vulnerabilities page and Posture → Packages need no structural change
  (rows are rows).
- Show a small source tag on each CVE row (`OSV` / `Microsoft` / `NVD`). Add
  "approximate" for `low` confidence, with a tooltip: "matched by product
  name only".
- The settings page lists the two new settings automatically, as seeded
  settings do.

### 6. Agent (second step, its own release)
- Add `vendor` (`omitempty`) to `InstalledPackage`:
  - rpm: `%{VENDOR}`;
  - dpkg: `Maintainer` from `dpkg-query`;
  - apk: the `m:` maintainer field;
  - Windows: registry `Publisher`.
- Old agents keep working: section 2's Linux rule falls back to
  override-only.
- Windows matching uses `vendor` as vendor evidence. A `low` match can
  become `high` when the publisher names the CPE vendor.

### Order of work
1. NVD sync + tables + settings, and a test of the parser on recorded NVD
   pages.
2. `cpe_match` + overrides, with unit tests:
   - Zimbra p45 against recorded NVD criteria;
   - Chrome, 7-Zip, and an openssl distro package that must not match;
   - generic names that must not match.
3. Scan integration (merge paths, confidence column, KEV rule) and the
   integration test.
4. UI source tag.
5. Agent `vendor` field (separate PR and agent release), then the Linux
   third-party rule.

Step 1 can be deployed alone so the mirror fills before the matcher ships.

## Calls I made (check these)
- AND/platform nodes are flattened, so the platform condition is ignored
  (section 1).
- `low` matches are shown, labelled "approximate", and never alert. The
  alternative is hiding them.
- Linux generic matching waits for the agent's vendor field. Until then,
  Linux NVD coverage is override-only.
- EPEL counts as distro, so it is skipped for NVD. EPEL also backports.
- Minimum product length 5 for vendor-less matches. This will be tuned on the
  real Windows inventory before release.

## Left to the builder
- Exact token-noise list and the version-run comparison details beyond the
  tests above.
- Redis key names for sync progress, and the page size used.
- Whether the product index is cached across scans.
