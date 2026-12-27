# Host behaviour baselines

`worker/worker/behavior.py` learns per host, from the telemetry agents already send (Linux eBPF and the `ss` fallback, Windows ETW; new listeners from Linux eBPF bind events), what is normal, and reports what is not. Server side, Linux and Windows alike; agents from the release with the `exe=` field on Linux network lines let Linux programs be told apart by path (older agents still work, by process name).

| Finding | When | Rule (level) |
|---|---|---|
| `behavior_rare_parent_child` | a parent → child pair (by file name) this host never ran, that at most 2 hosts of the group ever ran | Rare Parent-Child Process On Host (medium) |
| `behavior_new_rare_executable` | a program from a user-writable folder (`/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/root`, `\Users\`, `\ProgramData\`, `\Windows\Temp\`) first seen on this host and run by no other host of the group. Programs compare by path with the folder parts that change every run folded: GUIDs, hex ids, numbers and random unpack folders (`nsXXXX.tmp`, `is-XXXXX.tmp`, `tmpXXXXXX`, `_MEIxxxx`), so `%TEMP%\{GUID}\setup.exe` or `app-1.0.9001\app.exe` is one program across runs and updates; the file name itself is kept | New Rare Executable From User-Writable Folder (medium) |
| `behavior_rare_program_hash` | a program the agent hashed as it started (`program_seen`, agent 1.42+: once per SHA-256 a day, with the signature Windows verified) whose hash this host never ran and no other host of the group runs, with no verified or catalog signature, running from outside the user-writable folders above (those raise the path rule): a tool dropped elsewhere on the disk, a payload on a mounted ISO or VHD, a renamed copy. Programs in the system folders and Program Files are not hashed at start, so they never count | Unsigned Program Seen On No Other Host (medium) |
| `behavior_beaconing` | one program connecting to the same external address and port at least 8 times, median gap 10 s - 6 h, jitter (median absolute deviation / median) at most 0.2; or at least 12 times with jitter up to 0.4 while the gaps stay within a factor of 5 (p90 / p10), which is what Cobalt Strike (sleep minus up to 80 %) and Mythic (+/-50 %) jitter look like and a person browsing never does; once a day per program, address and port | Periodic Beaconing To External Host (high) |
| `behavior_beaconing_spread` | more than 3 hosts of the group picked up a timer to the same external address and port **after** they finished learning; once a day per destination. Replaces the per-host alerts that the fleet check silences past 3 hosts | Beaconing To One External Host Spreading Across Hosts (critical) |
| `behavior_dns_tunnel` | one program on a host resolved at least 30 distinct long (20+ characters left of the registered domain), high-entropy (3.5+ bits per character) names under one registered domain within an hour: iodine, dnscat2, DNS C2 channels; once a day per host and domain | Possible DNS Tunnel: Random Subdomains Of One Domain (high) |
| `behavior_new_listener` | a program bound a port (not loopback, not port 0; ports 32768 and up count as one) this host never saw it bind, after learning, that at most 2 hosts of the group bind: bind shells, backdoor listeners. Replaces the static "Non-Service Process Binding a Listening Port" rule, which never ran and would have flagged every UDP client | New Listening Port On Host (medium) |

- **Learning**: first-seen findings start `behavior_learning_hours` (platform setting, default 72) after a host's first process or network event. Beaconing is reported while a host learns too (an implant may predate the agent), but a program that kept a rhythm on a port during learning is the host's own timer (a backup job, a monitoring agent): after learning it is not reported again on that port, whatever address it calls. A program is known by its **full path** where the telemetry has one (Windows `Image`, Linux `exe=`): a lookalike `svchost.exe` in a temp folder is not the system's svchost timer. Baselines learned by bare name before paths were kept still cover programs outside user-writable folders. This is what keeps deployments of 1-3 hosts quiet, where the fleet check below never applies. The DNS tunnel check learns the same way: a domain a host looked up like that while it learned (antivirus reputation lookups) stays quiet afterwards.
- **Fleet prevalence** keeps the noise down: what several hosts of the group do is normal. A beacon destination more than 3 hosts call on a timer (updaters, monitoring) is not reported per host, with two exceptions: a program running from a user-writable folder is never a fleet service, and hosts that picked the timer up after learning are counted toward `behavior_beaconing_spread`, so an implant spreading across the group raises one critical alert instead of going quiet. A new rollout of legitimate software raises that alert once: add its program or network to `behavior_beacon_ignore`.
- **Left out of beaconing**: internal/private destinations, inbound Windows connections, DNS/NTP/NetBIOS/mDNS ports, and the programs, full program paths, IPs and CIDRs in `behavior_beacon_ignore` (platform setting, comma or newline separated). A bare program name does not cover a copy running from a user-writable folder; a full path covers that path only.
- **Left out of DNS tunnel**: the domains in `behavior_dns_tunnel_ignore` (and their subdomains), and the agent itself.
- **Timing** uses the event's own time when the line carries one (`event.start`, Linux eBPF), so a spilled batch delivered at once still keeps its rhythm; otherwise the time the worker sees the event.
- **State** lives in Redis under `siem:bhv:*` (sets per host and kind, capped at 50,000; fleet sets per group; 30 timestamps per beacon candidate), expiring after 90 days without use.

Findings are pushed back into the log stream as `siem_behavior` lines (`decoders/siem_behavior.yaml`), so dedup, policy exclusions, AI triage and SOAR apply as for any alert. A confirmed beacon destination can be blocked fleet-wide from the IP Blocklist page or a SOAR `ip_block` node.

Tests: `tests/worker/test_behavior.py`.

## C2 over legitimate services and DNS-over-HTTPS

Two Sigma rules cover C2 channels that look like ordinary HTTPS to reputable domains, where reputation feeds and the IP blocklist never fire; the signal is which program makes the request (tests: `tests/worker/test_c2_channel_rules.py`):

- **Program Other Than A Browser Resolved A Service Abused For C2** (`rules/net_c2_service_dns_non_browser.yaml`, medium): the Telegram bot API, Discord, paste and file-drop sites, ngrok / Cloudflare quick tunnels / localhost.run / serveo / pinggy, dynamic DNS and out-of-band collectors (interactsh, Burp Collaborator, webhook.site), resolved by anything but a browser or the service's own app. Suppress per program for developers who use ngrok on purpose.
- **Program Other Than A Browser Used A DNS-over-HTTPS Resolver** (`rules/net_doh_non_browser.yaml`, medium): a DoH resolver name, or HTTPS to a public resolver address (1.1.1.1, 8.8.8.8, 9.9.9.9, ...), from anything but a browser or Windows' own DNS client. Lookups inside HTTPS never reach the agent's DNS telemetry, the DNS tunnel check or the web block's DNS sink.

## UEBA entities from agent telemetry

UEBA (`worker/worker/ueba/`) models four entity types. Users and IP addresses come from logins; **hosts** and **programs** come from the same process and network telemetry as the findings above. Each is an hourly feature vector scored by an Isolation Forest and explained against a robust baseline.

| Entity | Value | Features (per hour) |
|---|---|---|
| `host` | hostname | process starts*, distinct programs, programs never run there in 7 days, shells started by non-shell programs, runs from user-writable folders, outbound connections*, distinct destination addresses, distinct destination ports, hour, weekend |
| `process` | `<file name>@<group>` (e.g. `powershell.exe@blue`) | starts*, distinct hosts running it, distinct parents, outbound connections*, distinct destination addresses and ports, hour, weekend |

\* context only: volume never raises an anomaly on its own. Typical findings: a host suddenly reaching 180 ports (internal scan, T1046), a web server spawning shells (T1059), a burst of never-seen programs (T1204), a tool running on 12 hosts within the hour (T1570).

- **Group baselines**: snapshots are stored under the entity's real group (all four types; before, every snapshot was `default`). After each hourly training, a group with at least 50 active snapshot-hours gets its own population baseline (`ueba:baseline:<type>:<group>`); reasons then read "vs typical … (group blue)". Smaller groups use the global one. An entity with 12+ hours of its own history is still compared with itself first.
- **Throttling**: telemetry is high volume, so host and process entities are scored at most once a minute each; counters update on every event.
- **Dashboard**: Behavior analytics → Entity type → Hosts / Programs; the model panel shows host and program snapshot counts.

Tests: `tests/worker/test_ueba_entities.py`.
