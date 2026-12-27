# Windows App Control (WDAC)

Linux agents refuse a blocked program before it runs (BPF LSM). Windows agents without a driver can only terminate it right after its start shows up in ETW. App Control closes that gap: the agent turns the execution prevention block rules into a Windows App Control (WDAC) policy, and Windows itself refuses the program.

## Turning it on

Policies → **Windows App Control**: `off` (default), `audit` (Windows logs what it would block, CodeIntegrity 3076; nothing is stopped), `enforce` (blocked, CodeIntegrity 3077). Start with audit and check the `App Control Would Block A Program (Audit)` alerts.

## What the policy holds

`agent/internal/appcontrol` builds it from Windows' own `AllowAll.xml` example plus deny rules, so **everything not named still runs**; a wrong rule cannot lock a host out.

- `path` block rules: FilePath deny for that executable.
- `dir` block rules: FilePath deny for `<dir>\*`.
- `hash` block rules cannot be translated (WDAC matches Authenticode hashes; the rules hold file SHA-256). Instead, every file a hash rule or the known-malware set terminated, and **every file the agent quarantines** (static ML, YARA, the known-malware set, an analyst's `quarantine_file` task), is denied by its **Authenticode hash** from then on (up to 1000, oldest out; `appcontrol/appcontrol.json` in the state dir). The agent computes the hash itself (`internal/authenticode` `Digest`, checked against the digests vendors signed into real programs) before the file is locked, and writes the rule straight into the policy, so the file need not exist when the policy is rebuilt and a copy under another name or folder is refused too. `restore_file` lifts the deny (a false positive). A file whose signature Windows trusts (embedded, or a catalog-signed Windows component) is never denied by hash: a quarantined copy of a system program has the same hash as the original. Files learned before this (by path) still work while they exist.
- `signer` block rules: the first program a signer rule terminated is kept as that publisher's sample (one per publisher, up to 200, `appcontrol.json`), and a deny at WDAC's **Publisher** level is built from it (`New-CIPolicyRule -Deny -Level Publisher`): ConfigCI reads the issuing CA and the publisher from the sample's signature, so every program that publisher signed is refused before it runs, any version, any folder. Building that rule is slow (from about a minute to over five on a GitHub runner), so it is done **once per publisher**, as a small policy fragment kept in `appcontrol\publishers\` (`FragmentScript`, its own 15-minute limit, one per reconcile, a failure retried after 30 minutes); every policy rebuild only merges the kept fragments, in seconds. Until a publisher's fragment exists its programs are still stopped right after they start. The deny lasts only while a signer block rule still names the publisher: turning the rule off lifts it at the next reconcile. A publisher that changes its issuing CA is still stopped at start; its WDAC deny covers the CA of the first sample. A publisher containing "Microsoft" is never turned into a deny. A script that times out reports the last step it reached (`timed out ... after merge`).
- `parent` rules and detect-only rules are not part of it.

One fixed policy id (`{5B4F2A6C-9D1E-4F3A-8C7B-2E6D1A0F9C35}`, name `SIEM Agent App Control`) is replaced on every change. The agent rebuilds it only when the plan changes (rules, learned files, mode), with the ConfigCI cmdlets, and activates it with `CiTool --update-policy` (Windows 11 22H2+, Server 2025) or, without CiTool, by copying it to `CodeIntegrity\CiPolicies\Active` and calling the `PS_UpdateAndCompareCIPolicy` CIM method. `off` removes it: immediately with CiTool, otherwise at the next reboot (`method=reboot`).

## Events and alerts

- `app_control` lines from the agent: `app_control_applied`, `app_control_removed`, `app_control_failed` (rule `Agent Could Not Apply App Control Policy`, medium). A failed plan is retried every 30 minutes; prevention keeps terminating matches meanwhile.
- A program refused before it runs leaves no process start, only CodeIntegrity events. The packaged Windows config collects `eventlog:Microsoft-Windows-CodeIntegrity/Operational` (log type `windows_codeintegrity`); agents enrolled earlier need that log source added. Rules: `App Control Blocked A Program` (3077), `App Control Would Block A Program (Audit)` (3076).

## Limits

- Needs the ConfigCI PowerShell module (Windows 10 1903+ / Server 2019+ editions that ship it); where it is missing the agent reports `app_control_failed`.
- FilePath rules apply to user-mode code; drivers are out of scope.
- Paths are taken as they are; rules with Linux paths are ignored on Windows.

Tests: `agent/internal/appcontrol` (plan, script content, PowerShell parser check where `pwsh` exists, controller behaviour, signer samples), `tests/worker/test_app_control.py`, `TestAppControlEnforcesAPathRule` (enforces a real policy against a copy of `whoami.exe`) `TestAppControlEnforcesAHashRule` (an unsigned program built by the test, learned by hash, renamed: refused; restore lifts it) and `TestAppControlEnforcesAPublisherRule` (learns the publisher of a third-party signed program on the runner, enforces a publisher deny, and a renamed copy elsewhere cannot start) on the windows-agent runner.
