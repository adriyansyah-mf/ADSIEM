# Device control

USB mass storage has its own guard (`usb_storage`, `agent/internal/usbguard`): it reports each stick or external disk, and blocks the ones not on `usb_allow`. Device control adds three settings. They use Windows' own Removable Storage Access policies, the registry values Group Policy writes, so no driver is needed.

Code: `agent/internal/devcontrol`.

## Settings

| Setting | Values | What it does |
|---|---|---|
| `usb_storage: read_only` | (with `off`, `audit`, `block`) | Reports like `audit`. Every USB disk plugged in after it is set can be read but not written. Windows: `RemovableStorageDevices\{53f5630d-…}\Deny_Write = 1`. Linux: `/etc/udev/rules.d/90-siem-usb-readonly.rules` runs `blockdev --setro` on each new USB block device. Allowed devices are read-only too: the Windows policy has no per-device exception. |
| `portable_devices` | `off` (default), `audit`, `block` | Phones, cameras and media players that connect over MTP/PTP (Android and iPhone file transfer) instead of as a disk. `audit` reports each one connected. `block` sets `Deny_Read` and `Deny_Write` for the two Windows Portable Device classes: the device appears, but its files cannot be opened or copied. Charging still works. Windows only. |
| `bluetooth` | `off` (default), `audit` | Reports each newly paired Bluetooth device (name, address), read from `BTHPORT\Parameters\Devices`. It is never blocked, because keyboards and mice use Bluetooth. Windows only. |

The agent checks every 15 seconds:
- It sets values the policy calls for and remembers what was there before.
- It puts that back when the setting goes off, unless someone changed the value since.
- A value removed while the setting is on is set again, raising **Device Control Policy Was Removed** (medium).

The policies apply to devices connected after they are set. A device already plugged in keeps the access it had until it is reconnected.

Uninstalling the agent (MSI, `uninstall.ps1`, deb or rpm) puts the values back as they were before the agent set them, and removes the Linux udev rule. A value someone changed since is left alone.

## Alerts

| Alert | Level | When |
|---|---|---|
| **Phone Or Camera Connected** | low | `portable_devices` audit or block, a device connected (`device_control.action` connected or blocked) |
| **Bluetooth Device Paired** | low | `bluetooth: audit`, a device paired |
| **Device Control Policy Was Removed** | medium | a policy value the agent set was removed and set again |

USB storage alerts are unchanged (`rules/usb_storage_*.yaml`).

## Not covered

- Running programs from USB drives specifically: use `read_only` and `block`, or App Control path rules.
- Printers, and CD/DVD writers (the same policy family has classes for them; not wired).
- Thunderbolt and FireWire direct memory access: turn on Kernel DMA Protection in firmware.
