# Central Intel

Central Intel Platform (CIP) is an optional service that ADSIEM can connect to. This page covers the connection and IOC sharing; ADSIEM works fully without it.

## Purpose

Connecting ties this ADSIEM installation to an organization in CIP, so that future parts of the feature can exchange threat intelligence. The connection starts from ADSIEM: ADSIEM calls CIP, CIP never calls ADSIEM. Requests are signed with an Ed25519 key that is generated in ADSIEM and never leaves its database. Payloads sent to CIP contain no hostnames, group names, usernames, paths or log content.

## Connect

Only a superadmin can open **Settings -> Central Intel** (`/settings/central-intel`).

1. In CIP, an administrator publishes the consent text and creates an enrollment token for the organization. A token is single use and valid for 7 days. CIP refuses to create tokens until a consent text exists.
2. In ADSIEM, enter the CIP URL (for example `https://cip.example.com`) and the token, then press **Lanjut**.
3. ADSIEM shows the organization name and consent text from CIP. Tick **Saya setuju**; **Hubungkan** stays disabled until you do.
4. After connecting, ADSIEM syncs every 300 seconds. **Sync now** queues an immediate sync.

**Putuskan** deletes the local identity after a confirmation. To connect again you need a new token. **Enroll ulang** opens the same token form to replace the identity of a frozen or revoked installation.

## Status

| Status | Meaning | What to do |
|---|---|---|
| Belum terhubung (`disconnected`) | No identity stored. | Connect with a token. |
| Terhubung (`connected`) | Enrolled and syncing. | Nothing. |
| Dibekukan (`frozen`) | CIP saw a signature counter that did not advance, which usually means two machines use the same identity (for example a restored backup). | Check for a duplicate installation, then use **Enroll ulang** with a new token. |
| Dicabut (`revoked`) | The installation or its organization was revoked in CIP. | Ask the CIP administrator; use **Enroll ulang** with a new token if the organization is restored. |

A network error or an unreachable CIP does not change the status. It only appears in "Error terakhir" and the next sync retries.

## Berbagi IOC

After you connect, ADSIEM shares indicators of compromise (IOCs) with the other organizations in CIP and receives a community list in return.

**What is sent.** Public IP addresses and networks (no wider than /24 or /48), domains, URLs and SHA-256 hashes that your analysts, SOAR playbooks or confirmed alerts added to the IP blocklist, web protection list or malware hash list. An IP blocked from an alert is sent only when that alert is high or critical and its techniques make it a brute force, C2 or exploit. A URL is sent as scheme, host and path only; its query and fragment never leave. Each report carries a kind and a category, never a reason.

**What is not sent.** Hostnames, group names, usernames, file paths, log content, case or alert details, the reason or reference you typed, and who added the entry. Private, loopback, link-local and internal addresses and names are dropped. Entries from feeds or from the community itself are never sent back. A value covered by any allowlist, whitelist or false-positive list of any group is not sent. What was sent is listed in **Dikirim** and nothing else leaves.

**Give-to-get, 7 days.** The community list is only kept while your installation also contributes. If no IOC upload succeeded in the last 7 days, ADSIEM shows the banner "Daftar komunitas dihentikan: belum ada unggahan IOC yang berhasil dalam 7 hari. Rules dan update tetap berjalan." Rules and updates keep working; the community entries stop being applied until an upload succeeds again (check the connection and **Error terakhir**).

**Tabs.** **Status** shows the connection. **Dikirim** lists what this installation sent (Tipe, Nilai, Jenis, Kategori, Batch, Waktu). **Diterima** lists what the community sent (Tipe, Nilai, Status, Skor, Org, Kategori/Family, Kedaluwarsa, Diabaikan), including entries you dismissed. Both tabs stay after you disconnect or CIP revokes the installation, so you can still audit everything that was sent or received.

**Community badge.** Received IPs, domains and hashes are merged into the IP blocklist, Web protection and Malware hashes with source **Community**. A row shows a badge such as `Community · 3 org · brute force · terakhir 2 jam lalu`: how many other organizations reported it, the category (brute force, C2, exploit, phishing, malware, scanning or lainnya) and when it was last seen. `Community · dilaporkan oleh Anda` means only your own report backs the entry. On a local row (manual, alert, YARA, ...) the badge `dilaporkan juga oleh N org` means N other organizations reported the same value. An IOC that only your own installation reported and that no other organization backs is listed in **Diterima** but is never blocked from the community list, so it cannot widen a decision you made for one group. The source filter on each page can show only Community rows. Community URLs are shown for information only; agents do not block them.

**Removing a community entry.** Only a superadmin can remove a community entry, because the decision applies to the whole installation and is permanent: the entry is not brought back. Removing it (or marking a community hash **Not malware**) opens **Hapus entri komunitas** and asks for a reason:

- **False positive**: the indicator is wrong (for example a legitimate service). The verdict is sent to CIP as feedback so other organizations can review it.
- **Tidak relevan untuk kami**: the indicator is real but not useful for you. It stays local; nothing is sent to CIP.

**Hapus** stays disabled until a reason is chosen. Community entries cannot be removed in bulk; remove them one by one. A user limited to a group who removes a community domain on Web protection only allowlists it for their own group, with no reason and no feedback. A user limited to a group does not see the all-groups community IPs, and cannot mark a community hash as not malware.

**Community hashes do not expire.** IPs and domains from the community carry an expiry and are removed when CIP withdraws them or the expiry passes. A community hash has no expiry and is only removed by a withdrawal from CIP. After you disconnect or the installation is revoked no withdrawal can arrive, so the community hashes already received keep blocking. To clear them, a superadmin marks each one **Not malware** on Malware hashes (one by one, no bulk) and picks **Tidak relevan untuk kami**, which stays local; **False positive** would queue feedback for a CIP the installation is no longer connected to. A community IP or domain can be removed the same way if you do not want to wait for its expiry.

## Sampel

Besides IOCs, ADSIEM can share the malware files themselves with CIP (for example `https://cip.example.com`) so other organizations can analyze them.

**What is uploaded.** Only the file bytes of a sample your agents detected as malware (the same files listed in [Malware samples](malware-samples.md)), plus its SHA-256, size, file type, the detection engine and the family label. A sample larger than 100 MiB is never sent. Samples are shared as TLP:AMBER: they are only available to CIP and its analysts and are **not shared with other client organizations**.

**What is not uploaded.** File names, paths, hostnames, group names, rule names, usernames and any log content or alert detail.

**Requirement.** The worker reads the files from the `malware_samples` volume, so that volume must be mounted in the worker container (read-only is enough). Without it no sample is offered and the **Sampel** table stays empty.

**Checking what happened.** Open **Settings -> Central Intel -> Dikirim**; the **Sampel** table below the IOCs lists each sample with its shortened SHA-256, type, size, engine, family, status and time. The status is **Terunggah** (the bytes were sent), **Sudah ada di pusat** (CIP already had that SHA-256, nothing was sent) or **Dilewati (alasan)** (it was not sent; the reason is the code CIP or the worker gave, for example `sample_too_large`). Each SHA-256 is handled once.

## Network

ADSIEM needs outbound HTTPS (port 443) to one hostname: the CIP URL. No inbound port is opened. Only `https` URLs are accepted.

## CIP_ALLOW_INSECURE

Setting `CIP_ALLOW_INSECURE=1` in the server-api environment also allows `http://` CIP URLs. Use it only in a lab or development setup; tokens and signed requests would otherwise cross the network unencrypted. Never set it in production.

## Without CIP

Nothing in ADSIEM depends on CIP. If you never connect, disconnect, or CIP is down, detection, alerting, cases and every other feature keep working. Errors from CIP are shown on the page and never stop the worker or the API.

## Konten (rules, decoder, YARA)

CIP can send signed Sigma rules, decoders and YARA rules. The worker checks the package signature against the public keys a superadmin pinned and applies it every sync cycle; with no pinned key every package is refused.

1. Pin the CIP content public key (get it from the CIP operator, not from the connection response): `PUT /api/central-intel/content` with `{"content_keys": ["<base64 public key>"]}`. The list replaces the old one, so for a rotation send both keys, then only the new one.
2. Choose the channel (`stable` or `testing`) and the mode in the same call. `auto` applies each package; `staged` holds it until a superadmin presses **Apply** in **Settings -> Central Intel**.
3. Local edits win. A rule, decoder or YARA rule you changed keeps its text and settings and shows a "newer version available" chip; an unedited one is updated in place and keeps its enabled state and level override. Objects CIP deprecates are disabled, never deleted. A failed object (it does not compile, or its name is already used locally) is listed in the content report and retried next cycle.

Known limits: the worker image has no YARA compiler yet, so CIP YARA objects fail until it is added; a new version of an object currently arrives as a separate object instead of updating the earlier one. See the CIP content runbook for the operator side.
