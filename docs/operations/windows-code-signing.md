# Windows agent code signing (Authenticode)

Smart App Control (Windows 11) and WDAC policies block unsigned programs. With
an unsigned `siem-agent.exe` on such a host:

- the MSI cannot run its uninstall token check, so `msiexec /x` fails with
  `Error 1721` at `VerifyUninstallToken` (Code Integrity event 3077), even as SYSTEM;
- the service may not start after a reboot.

The release workflow signs `siem-agent.exe` (in the MSI and in the zip) and the
MSI itself when these repository **secrets** are set:

| Secret | Value |
| --- | --- |
| `WINDOWS_SIGNING_CERT` | base64 of the `.pfx` (certificate + private key): `base64 -w0 cert.pfx` |
| `WINDOWS_SIGNING_PASSWORD` | the `.pfx` password |

Optional: `WINDOWS_SIGNING_TIMESTAMP_URL` (env) changes the RFC 3161 timestamp
server, default `http://timestamp.digicert.com`. The timestamp keeps signatures
valid after the certificate expires.

Without the secrets the build still succeeds and logs a warning; the packages
are unsigned. `build-msi.ps1 -RequireSigning` (or `REQUIRE_SIGNING=1` for
`build-windows.sh`) makes a missing certificate an error.

The `.sig` files for self-update (`AGENT_UPDATE_SIGNING_KEY`,
[agent-self-update.md](agent-self-update.md)) are separate and made after
Authenticode signing, over the signed files.

## Which certificate

Smart App Control only trusts certificates that chain to a root in the
Microsoft Trusted Root Program, i.e. a public code signing certificate (OV or
EV). A self-signed certificate does not help on user machines (CI uses one only
to test the pipeline).

Since June 2023 public CAs must keep code signing keys on a hardware token or
cloud HSM, so a new certificate usually cannot be exported as a `.pfx`. The
`.pfx` secrets work for a certificate that can be exported; for a cloud signing
service (Azure Trusted Signing, DigiCert KeyLocker, SSL.com eSigner) the
signing call in `agent/packaging/sign-windows.ps1` and
`agent/packaging/build-windows.sh` needs that service's tool instead.

## Code

- `agent/packaging/sign-windows.ps1`: signtool, sign + `verify /pa`, 3 attempts.
- `agent/packaging/build-msi.ps1`: signs the exe before WiX embeds it, then the MSI.
- `agent/packaging/build-windows.sh`: signs the zip's exe with osslsigncode.
- `.github/workflows/windows-agent.yml`: `msi-smoke` and `zip-signing` sign
  with a throwaway self-signed certificate and check the signatures.
