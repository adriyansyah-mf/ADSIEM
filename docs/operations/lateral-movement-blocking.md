# Lateral movement blocking

An attacker who owns one machine reaches the next through its remote administration ports. The tools are SSH, SMB (PsExec, file shares), RPC (WMI, DCOM, remote services and tasks), RDP and WinRM. Group policy `lateral_movement` lets only the hosts that should administer a machine reach those ports. Everyone else is reported, or dropped by the host's own firewall. No kernel driver is needed: nftables on Linux, the Windows Filtering Platform (WFP) on Windows, Windows Firewall rules as a fallback.

The server-side [lateral movement graph](lateral-movement.md) shows who reaches whom. This page is about stopping it on the endpoint. Code: `agent/internal/lateral`, `agent/internal/firewall/lateral.go`.

## Settings

| Setting | Meaning |
|---|---|
| `lateral_movement` | `off` (default), `audit` or `block` |
| `lateral_allow` | Addresses or CIDRs that may reach the ports. For example jump hosts, the admin VLAN, backup and management servers (SCCM, Ansible, monitoring), and the domain controllers (they talk RPC/SMB to members). `block` needs at least one. |
| `lateral_ports` | TCP ports. Empty means 22 (SSH), 135 (RPC), 139 and 445 (SMB), 3389 (RDP), 5985 and 5986 (WinRM). |

**Always allowed, whatever the list says:**
- loopback;
- the SIEM server;
- the gateway;
- the firewall's protected IPs (`firewall.protected_ips`).

## Modes

| Mode | What happens |
|---|---|
| `off` | Nothing. |
| `audit` | Every inbound connection to a watched port from outside the allow list raises **Admin Connection From Outside The Allowed Networks** (medium). The alert names the source (`source.ip`), the port and service, and the process that took it. It is raised once per source and port an hour, at most 30 a minute. Linux sees the connections through the eBPF network watch, Windows through the ETW sensor. |
| `block` | The firewall drops **new** inbound connections to the ports from outside the allow list. Sessions already open when the block arrives stay up. The agent reports `action=enforced` with the ports, the allow list as enforced and the backend. A connection that still reaches a port raises the inbound alert, which means the block is not working. |

**Block on each OS:**
- **Linux:** an `inet siem_lateral` nftables table. It is hooked before the agent's other rules and only drops `ct state new`.
- **Windows:** WFP filters in a dynamic session on the inbound accept layer. They go away when the agent stops, and come back when it starts. If WFP is refused, a `SIEM-LAT-in` Windows Firewall rule blocks the ports from every address outside the list. Firewall rules have no exceptions, so the rule names the complement of the list. In both cases a block wins over the host's own allow rules.

Block needs the agent's firewall (`firewall.enabled`, on by default). When it cannot be put in place, **Agent Could Not Block Lateral Movement** (medium) names the reason, for example a disabled or degraded firewall, or an empty `lateral_allow`. The agent tries again with the next policy. The server also refuses to save `block` without an allow list.

## Rolling it out

1. **Start with `audit`** and the group's admin networks in `lateral_allow`.
2. **Review the alerts for a week.** Each source is either an admin tool you forgot (add it to the list) or something to investigate.
3. **Switch to `block`.** Workstation groups come first: they rarely need to accept SSH, SMB, RPC, RDP or WinRM from anyone but IT. Servers come later, once their management sources are all listed. File servers need SMB from their clients, so leave 445 and 139 out of `lateral_ports` there. Domain controllers need it from every member, so leave them out.
4. **Locked out?** Open sessions stay up. Otherwise:
   - switch the group back to `audit`, which lifts the block at the next policy sync;
   - or stop the agent: WFP filters go with it, and on Linux `nft delete table inet siem_lateral` removes the table.

## Limits

- **TCP only:** SMB over QUIC, WinRM over custom ports or SSH on another port are out unless their ports are added. UDP (NetBIOS 137/138) is not filtered.
- **Inbound only:** the host can still reach others. Blocking its outbound admin traffic is the other hosts' block.
- **Audit coverage:** audit needs the network sensor: eBPF network watch on Linux, the ETW sensor on Windows (off when Sysmon is installed, in which case use the Sysmon network events and the [graph](lateral-movement.md)).
- **No drop alerts:** connections the block drops are not reported one by one. The `windows_security` 5157 events (when the Filtering Platform audit is on) and nftables counters show them.

Tests: `agent/internal/lateral` (plan, apply and failures, inbound reporting from Linux and Windows lines), `agent/internal/firewall` `TestSetLateral*`, `TestLateralComplement`, `TestWFPLateralFilters`, `TestNetshLateralBlocksTheComplement`, and on an elevated Windows host `TestWFPLateralBlocksAPortExceptAllowed` (the `windows-agent` workflow). Also `tests/worker/test_lateral_guard.py` and `tests/server-api/test_agent_policy.int.py`.
