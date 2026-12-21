# Central Intel

Central Intel Platform (CIP) is an optional service that ADSIEM can connect to. This page covers the connection only; ADSIEM works fully without it.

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

## Network

ADSIEM needs outbound HTTPS (port 443) to one hostname: the CIP URL. No inbound port is opened. Only `https` URLs are accepted.

## CIP_ALLOW_INSECURE

Setting `CIP_ALLOW_INSECURE=1` in the server-api environment also allows `http://` CIP URLs. Use it only in a lab or development setup; tokens and signed requests would otherwise cross the network unencrypted. Never set it in production.

## Without CIP

Nothing in ADSIEM depends on CIP. If you never connect, disconnect, or CIP is down, detection, alerting, cases and every other feature keep working. Errors from CIP are shown on the page and never stop the worker or the API.
