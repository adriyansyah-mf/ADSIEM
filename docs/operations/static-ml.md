# Static ML (unknown files)

Hashes and YARA only catch what someone has seen before. The static ML check scores files nobody has a signature for, from their structure alone, like the "machine learning" engine of an EDR. It runs inside the agent, offline, on Linux and Windows alike.

| File | Engine (`ml.engine`) | How |
|---|---|---|
| Windows program (PE: exe, dll, sys, .NET) | `ember2024_lgbm` | gradient-boosted trees (LightGBM) trained on EMBER2024 (files from Sep 2023 to Dec 2024), evaluated in Go (`agent/internal/mlscore`) |
| Linux program (ELF) | `ember2024_elf_lgbm`, `elf_heuristic` | a model trained on EMBER2024's ELF files, and weighted traits (mining pool URLs, miner names, UPX packing, missing section headers, packed sections, reverse-shell and persistence strings); the higher of the two levels counts, `ml.reasons` lists the traits found |
| HTML page (`.html`, `.htm`, `.hta`, `.svg`, or content starting with markup) | `html_lgbm` | LightGBM on 58 static page features (forms and password fields, where forms post, redirects, hidden iframes, `eval`/`atob`/escapes, base64 blobs, Blob/download smuggling, brand names in the title, Telegram exfiltration, text-to-markup ratio...), read in one pass in Go (`agent/internal/mlscore/html.go`); no script runs. See [HTML pages](#html-pages) |

Both kinds are checked on both systems: a Windows dropper on a Linux file server or a Linux miner in a Windows share are worth knowing about. A file starting with `MZ` is always scored, also when its headers are broken (the byte and string features still count).

## What is scanned

Every file the on-access scanner reads: new and changed files in the YARA watched folders (`yara.watch_paths`, defaults Downloads, Temp, web roots, `/tmp`, `/dev/shm`...), up to `yara.max_file_size_mb`, whether or not YARA rules are loaded, and the files inside archives, disk images and HTML pages (see [YARA, inside containers](yara.md#inside-containers)). Unchanged files are not scored again. With `yara.disabled: true` nothing is scored. Files whose hash is in the [known-malware set](malware-hashes.md) are left to that check.

On Linux a program that starts is also scanned. A script and its interpreter are each scanned under their own name: the script as itself, the interpreter (`/proc/<pid>/exe`, left out when it is an OS program) as the interpreter. Agents up to 1.43.0 read the interpreter under the script's name, so Zimbra's control scripts were reported (and uploaded as [samples](malware-samples.md)) with the heuristics' verdict on bash.

The ELF heuristics' "packed / encrypted content" trait (a section of 4 KB or more with entropy above 7.4) leaves out compressed debug information the loader never maps (`.gnu_debugdata`, `.debug*`, `.zdebug*`, compressed sections). RHEL, Fedora and their rebuilds ship every binary with an xz-compressed `.gnu_debugdata`; with the `/dev/tcp/` string bash itself carries, their stock bash scored 0.45 (`suspicious`).

## Levels and actions

| Level | Threshold (PE and ELF models) | ELF heuristics | Rule (level) |
|---|---|---|---|
| `malicious` | score above the one where 0.1% of the benign test files score | 0.70 (at least two strong traits) | Static ML Malicious File (high); quarantined: Static ML Malicious File Quarantined (medium) |
| `suspicious` | above the 1% one | 0.45 | Static ML Suspicious File (low) |

Group policy (**Policies** page) `ml_action`:

- `detect` (default): alerts only.
- `block`: `malicious` files are quarantined like the *quarantine_file* task (restorable with *restore_file*). `suspicious` files are never quarantined.
- `off`.

Exclusions with the **Static ML** scope (path, program, SHA-256) turn it off for matching files: use them for in-house builds, installers or packers that score high. Windows users get a pop-up for `malicious` files when the policy's pop-ups are on.

### Signature and origin (Windows programs)

The model does not see Authenticode signatures (see [Features](#features)), and most of its false positives on known-good software are signed installer stubs and plug-ins. A flagged PE file is therefore looked up once more (`agent/internal/filetrust`) before it is reported:

| What the agent finds | Effect on the level |
|---|---|
| Signature verified by Windows (`WinVerifyTrust`, embedded or system catalog) | one level down: `malicious` → `suspicious`, `suspicious` → not reported. Never quarantined on the model's word. |
| Signature that no longer matches the file, or a certificate in the Disallowed store | `suspicious` → `malicious` |
| Unsigned, and its Mark of the Web says it came from the internet (ZoneId 3 or 4) | `suspicious` → `malicious` |
| Anything else (untrusted root, expired certificate, no mark) | unchanged |

Nothing goes from clean to flagged and nothing becomes quarantinable here: quarantine still needs the model's own 0.01% threshold. Revocation is not checked online, so a scan never waits on the network. A file inside an archive gets its container's Mark of the Web, and its signature is only read, not verified; on Linux signatures are only read. `ml.reasons` says what changed the level. The lines (and YARA match lines) carry `file.code_signature.status`, `file.code_signature.subject_name`, `file.zone_id`, `file.origin_url` and `file.origin_referrer_url`. Archives, disk images and documents with a Mark of the Web from the internet are also scanned ahead of other files.

### The fleet's say (first sight)

Cloud protection products block an unknown file the first time any customer sees it. ADSIEM does the same within your fleet. When an **unsigned** PE file scores `malicious` but stays under the 0.01% quarantine bar, the agent asks the server on how many hosts of its group that SHA-256 ever ran (`POST /api/ingest/prevalence`, `agent/internal/reputation`; the counts come from the worker's 90-day `program_seen` baselines that also drive *Rare program hash*). With at most one host (this one), the verdict becomes quarantinable: in `ml_action: block` the file is quarantined, and `ml.reasons` says `unsigned and run on no other host of the fleet`. A file the fleet already runs on two or more hosts stays reported only. Files in Program Files and the system folders are never asked about: their starts are not hashed, so the server has no sightings for them and its count of 0 says nothing.

Signed files, merely `suspicious` files, ELF files and an unreachable server (answers are cached for an hour; a failure is retried after a minute) never change. Quarantining also denies the file by its Authenticode hash in App Control ([App Control](app-control.md)).

### What the imports allow (Windows programs)

A flagged PE file also gets, in `ml.reasons`, the capabilities its import table covers (`agent/internal/apicap`): for example `imports for process injection (T1055): VirtualAllocEx, WriteProcessMemory, CreateRemoteThread`. A capability counts only when every step of its pattern is imported; single APIs are left out because ordinary software calls them every day. Patterns: process injection, thread hijacking, process hollowing, keylogging, screen capture, clipboard hijacking, LSASS dumping, token theft, debugger detection, download-and-run, file encryption across directories, service creation, killing other processes, driver loading.

This explains a verdict and never changes it: the level, the score and quarantine stay the model's. Imports show what a program can do, not what it did, and programs that resolve their APIs at run time (GetProcAddress, API hashing, packers) import none of them. Ordinal and delay-load imports are not read. On the 2026-12-25 MalwareBazaar set 34 of 300 samples (200 PE) match a pattern; on 595 executables of `C:\Windows\System32` 43 (7.2%) do, mostly token handling and debugger checks, which is why the tag is shown only next to a flagged verdict. The table is ADSIEM's own, written from the Windows API documentation and MITRE ATT&CK.

## HTML pages

Phishing kits, redirectors and HTML smuggling arrive as `.html` attachments and downloads; YARA and the program models catch almost none of them (0.1% of 1,353 MalShare pages in the [benchmark](detection-benchmark.md)). The HTML model scores every page the scanner reads, with the same levels and `ml_action` as programs.

Training (`ml/html/train.py`, vectors from the agent's own extractor `agent/cmd/htmlfeat`): 1,353 MalShare HTML samples (Dec 2025, Jan 2026) against 42,771 HTML pages from two Common Crawl files (CC-MAIN-2026-39). Grouped five-fold cross-validation: crawled pages grouped by site, samples by their tag skeleton, so no site and no kit template is on both sides of a split.

| | Detected at 0.1% false positives (`malicious`) | at 1% (`suspicious` or more) |
|---|---|---|
| all 1,353 pages | 71.8% | 81.1% |
| with a password form (174) | 92.0% | 93.1% |
| redirectors (932) | 89.8% | 93.7% |
| obfuscated script (296) | 77.0% | 84.5% |

ROC AUC 0.966 to 0.984 over the five folds. On 3,525 HTML files of a Kali host (`/usr/share/doc`, `/usr/share/javascript`, Python packages), which the model never saw: 3 reach `malicious` (0.09%: an exiftool page titled "Apple", a tape example, the AWS CLI SSO page) and 13 reach `suspicious` or more (0.37%), mostly small example pages with a form or a redirect.

Two rules sit on top of the model (`agent/internal/mlscan`):

- **Reported, not quarantined.** The model has no 0.01% threshold, so in `ml_action: block` a `malicious` page is reported and an analyst decides; it is not quarantined on the model's word.
- **A page that can do nothing is clean.** A page with no form, input, iframe, redirect (meta refresh, `location`, `window.open`, timed redirect), `eval`/`atob`/`unescape`/`fromCharCode`/`charCodeAt`, base64 blob, data URI, Blob/download, `fetch`/AJAX post, event handler, `<base>` or wallet words can neither phish, redirect nor smuggle, whatever its layout scores (`mlscore.HTMLActions`). Framework app shells are such pages: on 2026-12-28 a developer's Next.js build output (`.next/server/app/*.html`, script tags and flight data only) scored 0.53 to 0.59, over the 0.512 threshold, and 140 pages were quarantined. Of 17 such pages 14 are now clean; the login and error pages, which have forms, stay `suspicious`. Not measured again on the MalShare set: a page the rule clears shows none of the features the redirector, password-form and obfuscation numbers above rest on.

Limits: the malicious side is one source (MalShare), mostly redirectors; real phishing kits with password forms are 174 pages and HTML smuggling only 1, so the smuggling features are untested by real samples. Small legitimate login, OAuth redirect and example pages are where false positives come from: exclude them with a Static ML exclusion. A page that loads its whole form from the attacker's server at run time shows little to a static model.

## How good it is

Trained on EMBER2024 (Joyce et al., 2025): Win64 and .NET training files (Sep 2023 to Sep 2024) and the first six test weeks of Win32 (22 Sep to 2 Nov 2024; EMBER2024's 12 GB Win32 training file was not used), 1.06 million files, half malicious. Tested on the last six weeks (3 Nov to 14 Dec 2024), which the model never saw:

| Files | ROC AUC | Malware detected at 1% false positives (suspicious) | at 0.1% (malicious) |
|---|---|---|---|
| all PE, 209,344 | 0.998 | 96.4% | 85.5% |
| Win32, 89,760 | 0.998 | 95.9% | 82.9% |
| Win64, 59,584 | 0.999 | 97.1% | 90.4% |
| .NET, 60,000 | 0.997 | 96.5% | 84.8% |
| ELF, 12,000 (ELF test set) | 0.993 | 90.0% | 50.0% |

The ELF test set has 6,000 benign files, so its 0.1% threshold rests on 6 of them: take that column as rough.

Quarantine bar: a `malicious` file is quarantined on the model's word alone only when it scores above the 0.01% threshold (where 0.01% of the benign test files score higher). PE: 75.0% of all PE files detected at 0.01% false positives (Win64 84.9%, Win32 70.3%, .NET 72.5%), measured on 104,688 benign test files. ELF: 47.3% detected, measured on 15,928 benign files: EMBER2024's 6,000 and 9,928 ELF files from Debian 12 (bookworm, main, amd64) packages that are not in EMBER2024 (`ml/v3/elf_benign.py`). None of either set scores above it. The Debian files score lower than EMBER2024's benign files (none reaches even the 1% threshold), so they only set the 0.01% bar; the 1% and 0.1% thresholds stay those of EMBER2024's own test set.

Recent samples from malware URLs (URLhaus, 2026-11-03, `agent/cmd/detbench`): every labelled stealer was scored `malicious` (SalatStealer 3/3, RustyStealer, SnappyClient, all above 0.99), which the previous model (EMBER 2018) had scored clean; the Mozi ELF samples too.

On known-good software from a Linux workstation (2026-11, `go test -run TestSurvey ./internal/mlscan` with `MLSCAN_DIRS`):

| Files | malicious | suspicious |
|---|---|---|
| 10,702 PE, 7,418 distinct (.NET SDK, PowerShell 7, NSIS, MariaDB, mingw, Steam and Proton, VS Code) | 3 distinct (25 copies): wine-mono's two `csc.exe` stubs in Proton prefixes, NSIS's `RegTool` | 86 distinct (101 copies), mostly NSIS installer stubs and plug-ins and Steam game files |
| 20,999 ELF (/usr/bin, /usr/sbin, /usr/lib/x86_64-linux-gnu, gcc, Steam runtimes) | 0 | 0 |

So about 0.04% of distinct known-good programs reach `malicious` and 1.2% `suspicious`, in line with the thresholds. The previous model (EMBER 2018) was quieter on the same files (none malicious) but scored every current stealer above clean.

Read these honestly:

- The model is a second opinion beside hashes, YARA and behaviour rules, not a verdict.
- 0.1% of benign files is still one in a thousand: on a developer machine full of unusual binaries, expect some `malicious` scores on good software. Start with `detect`, review a week of alerts, add exclusions, then turn on `block` where it fits.
- The test weeks end in December 2024; detection drifts as malware changes. Retrain when EMBER publishes newer data (`ml/v3/train.py`).

## Features

EMBER2024's "feature version 3" groups, computed as its `thrember` package does with `pefile` and reproduced in Go (`agent/internal/mlscore/v3.go`): file size, entropy and first bytes; byte histogram; byte/entropy histogram; printable strings and 77 keyword and IOC patterns; COFF, optional and DOS headers; sections (sorted by address and aligned as pefile does), overlay; imports (pefile's name checks and ordinal names); exports; data directories; Rich header. Left out: Authenticode details (a full PKCS#7 parser) and pefile's own parse warnings. The vector (2,472 numbers, FNV-1a feature hashing, ours) is built by `ml/v3/vectorize.py` and, identically, `vector_v3.go`.

Checked on 1,500 local PE files (.NET, PowerShell, mingw, Steam, Windows tools): every group of the Go extractor equals `ml/v3/reference.py` (pefile 2024.8.26), and the Go vector equals the Python one (`ml/v3/compare.py`, `compare_vectors.py`). The Go scores equal LightGBM's on 50 test vectors per model (`TestModelMatchesLightGBM`, `TestELFModelMatchesLightGBM`).

## Rebuilding the models

```sh
python -m venv .venv && .venv/bin/pip install -r ml/requirements.txt
# EMBER2024 from Hugging Face (joyce8/EMBER2024): Win64_train, Dot_Net_train, ELF_train and the
# *_test zips (Win32_train.zip too if you can: 12 GB); put a <name>.done file next to each zip
.venv/bin/python ml/v3/train.py ember2024/ agent/internal/mlscore/model.json.gz --kind pe
# benign ELF files from Debian packages for the ELF 0.01% threshold (needs thrember from
# github.com/FutureComputing4AI/EMBER2024 installed; downloads about 3,000 packages)
.venv/bin/python ml/v3/elf_benign.py ember2024/ ember2024/Debian_ELF_benign.jsonl --target 8000
.venv/bin/python ml/v3/train.py ember2024/ agent/internal/mlscore/model_elf.json.gz --kind elf --rounds 400 --leaves 64 \
    --extra-test Debian_ELF_benign.jsonl
cd agent && go test ./internal/mlscore    # Go scores match LightGBM's
```

The PE model needs about 20 GB of RAM (1.06 million vectors) and about 30 minutes on 14 cores; the zips are read as they are (never unpacked) and vectors are cached per week.

EMBER2024 is published under the Apache-2.0 licence (dataset card on Hugging Face, `FutureComputing4AI/EMBER2024`); pefile, whose tables `pefile_consts.go` is generated from, under MIT.
