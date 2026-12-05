# Network flows (NetFlow v5/v9, IPFIX)

Routers, switches and firewalls export one record per connection (addresses,
ports, protocol, bytes, packets) to the `netflow-collector` service. The
collector sums them per minute and writes the summaries to daily Elasticsearch
indices `netflow-YYYY.MM.DD`. Flows do **not** pass through the log pipeline
(`siem:logs`), so even a busy router's flow volume does not use worker
capacity. The **Investigate → Network** page (`/network-flows`) shows them.

```
device ──UDP 2055 (NetFlow) / 4739 (IPFIX)──▶ netflow-collector ──_bulk──▶ netflow-* (Elasticsearch)
                                                    │                            │
             syslog_sources: exporter CIDR → group ─┘     every 5 min: detections ┴──▶ alerts
```

## Formats

| Input | Notes |
|---|---|
| NetFlow v5 | fixed records; the header's sampling interval scales bytes and packets back up |
| NetFlow v9 | templates are kept per exporter and source ID; data that arrives before its template is dropped (counted as `no_template`) until the exporter resends it, usually within a few minutes |
| IPFIX (v10) | variable-length and enterprise (vendor) fields are skipped correctly; options records are ignored |
| sFlow | not supported |

Either port accepts any version. Bytes come from `IN_BYTES`/`octetTotalCount`
(or initiator octets), packets likewise; a sampling interval in the record
(`samplingInterval`, `samplingPacketInterval`) scales them up.

## Registering an exporter

An exporter is accepted only if its address falls inside a source registered
and enabled under **Environment → Syslog devices**, whatever that source's log
type. The registration sets the group, so one entry covers a device's syslog and
its flows. Packets from any other address are dropped and listed (to a
superadmin) on the Network flows page under *Dropped: unregistered exporters*;
registering the address clears it from that list.

## Device configuration

FortiGate (FortiOS 7.4; on 7.0/7.2 `set collector-ip` sits directly under
`config system netflow`, without the `collectors` block):

```
config system netflow
    config collectors
        edit 1
            set collector-ip <SIEM IP>
            set collector-port 2055
        next
    end
    set template-tx-timeout 60
    set active-flow-timeout 60
end
config system interface
    edit "wan1"
        set netflow-sampler both
    next
end
```

Cisco IOS (Flexible NetFlow, v9):

```
flow exporter SIEM
 destination <SIEM IP>
 transport udp 2055
 export-protocol netflow-v9
flow monitor SIEM-MON
 exporter SIEM
 record netflow ipv4 original-input
interface GigabitEthernet0/0
 ip flow monitor SIEM-MON input
```

MikroTik RouterOS:

```
/ip traffic-flow set enabled=yes interfaces=all
/ip traffic-flow target add dst-address=<SIEM IP> port=2055 version=9
```

The host ports are `NETFLOW_HOST_PORT` (default 2055) and `IPFIX_HOST_PORT`
(default 4739) in `.env`. Allow those UDP ports from the devices only.

FortiGate notes:

- Set the two timeouts. They default to 1800 seconds: the v9 template, without
  which no flow can be decoded, and every long-lived flow then arrive only every
  half hour.
- Put the sampler on the WAN interface for internet traffic, and on a logical
  interface (VLAN, hard-switch, zone member) for traffic between segments, not on
  the member ports. Traffic switched between ports of one hard-switch never
  reaches the CPU and is not exported. Sampling both WAN and an inside interface
  counts a session that crosses both twice.
- Behind NAT the packets arrive from the public address: it is listed under
  Exporters -> Dropped senders until registered.

## Checking the path

`worker.netflow.testgen` sends made-up NetFlow v5 records (public remote
addresses, so country and network fill in):

```
docker compose exec netflow-collector python -m worker.netflow.testgen --minutes 2
docker compose exec netflow-collector python -m worker.netflow.testgen --ioc <an address on the IP blocklist>
```

From inside the container the packets come from 127.0.0.1: register 127.0.0.1
under Syslog devices for the test and remove it afterwards.

## What is stored

One document per (group, exporter, source IP, destination IP, protocol, service
port, input and output interface, post-NAT addresses) per minute: `bytes`,
`packets`, `flows`, OR-ed `tcp_flags`, `direction`. NetFlow is one-way, so a TCP
session is two documents. The service port is the lower of the two ports, so a
request and its response share the same port (443) and ephemeral client ports
do not multiply documents.

`direction` compares both sides against private, loopback, link-local and
multicast/broadcast ranges (plus `netflow_internal_networks`, below):
`outbound` (internal → internet), `inbound`, `internal`, `external` (transit).
Multicast and broadcast (`ff02::16`, `224.0.0.251`, `255.255.255.255`) count as
internal: they never leave the local network.

| Field | From |
|---|---|
| `in_if`, `out_if` | the ifIndex the flow entered and left the exporter by (`INPUT_SNMP`/`OUTPUT_SNMP`, IE 10/14); absent when the exporter sends 0 |
| `in_iface`, `out_iface` | the interface's name, when the exporter describes its interfaces in options records (ifIndex with `interfaceName`/`interfaceDescription`, IE 82/83); otherwise `if<index>` |
| `nat_src_ip`, `nat_dst_ip` | the address after NAT (`postNATSourceIPv4Address`/`postNATDestinationIPv4Address`, IE 225/226, and the IPv6 pair 281/282), only when it differs from the original |

Because the interfaces are part of the key, a session exported on two
interfaces (sampler on WAN and LAN) is two documents: filter on one interface
(the **Interfaces in/out** cards of the Overview, or `iface=` in the URL) to
count it once. Searching an IP also finds flows whose post-NAT address is that
IP, so the firewall's public address shows the internal hosts behind it.

Each new or changed template is logged once by the collector
(`netflow_template`, with its field IDs): `docker compose logs netflow-collector
| grep netflow_template` shows whether a device sends interfaces, NAT or
interface names.

A minute holds at most 200,000 summaries; beyond that, flows are counted as
dropped (`siem_netflow_dropped_total{reason="window_full"}`). If Elasticsearch is
down, up to 30 minutes of summaries are held and retried.

## Enrichment

Each summary gets, as it is written:

| Field | From |
|---|---|
| `remote_ip`, `remote_country`, `remote_country_name` | the end outside the network (destination of outbound, source of inbound traffic), GeoLite2 City in `./mmdb` |
| `remote_asn`, `remote_org` | GeoLite2 ASN: the network that owns that address |
| `ioc_ip`, `ioc_cidr`, `ioc_source`, `ioc_reason` | either end falls in an active IP blocklist entry of the flow's group or of every group: manual blocks, SOAR and alert blocks, threat feeds such as Tor exits (IP Blocklist page) |

Internal means private address space plus `netflow_internal_networks`: list the
organisation's own public ranges there (comma separated CIDRs), or traffic from a
public server is counted as transit and gets no country. Lookups are local; no
address leaves the host. The blocklist is reloaded every minute.

**Whitelisting a listed address.** The Threat intel card of Network flows (and
the threat-intel banner of a host page) has a **Whitelist** button. It adds the
address to the IoC whitelist (`/ioc-whitelist`) in mode `silence` for the
caller's group: within a minute its new flows are no longer marked `ioc_*` and
no `Threat-intel match` alert is raised (alert creation also skips it, as for
any silence entry). Flows written before stay marked, and alerts already raised
stay open; the card then shows "Whitelisted · no alerts" for the address. A
`protect` entry does not hide flows or alerts. Remove or disable the entry on
the IoC whitelist page to undo it.

## Detections

Raised by the collector as soon as a minute is written (about a minute after
the device exports):

| Alert | Condition (setting) | Severity / MITRE |
|---|---|---|
| `[NetFlow] Threat-intel match: <host> contacted <ip> (<reason>)` | a flow to or from a blocklisted or feed address (`netflow_ioc_alerts`, true) | high · T1071 when the internal host reached out |
| `[NetFlow] Exporter <name> (<ip>) stopped sending flows` | a registered exporter sent nothing for `netflow_silent_minutes` (15; 0 = off). Once per silence | medium |

Every 5 minutes, as Elasticsearch aggregations:

| Alert | Condition (setting) | Severity / MITRE |
|---|---|---|
| `[NetFlow] Large outbound transfer from <ip>` | an internal host sent more than `netflow_exfil_mb` (1024) MB to the internet in the last hour | high · T1048 |
| `[NetFlow] Port scan: <ip> reached N ports on <host>` | an internal host reached `netflow_scan_ports` (100) ports of one host in 15 minutes | medium · T1046 |
| `[NetFlow] Host sweep: <ip> reached N hosts on port P` | an internal host reached `netflow_sweep_hosts` (50) hosts on one port in 15 minutes | medium · T1046 |
| `[NetFlow] Beaconing: <ip> contacted <remote> on port P at a regular interval` | an internal host contacted one internet address and port over TCP/UDP in at least `netflow_beacon_events` (12) minutes of the last 6 hours, at a regular interval (see below). Checked every 15 minutes; one alert per pair a day | medium · T1071 |

**Beaconing** is how most malware calls home: a request every few minutes to
its command-and-control server, for hours. With one-minute summaries, a pair
(internal host, remote address, port) counts as a beacon when:

- it was active in at least `netflow_beacon_events` minutes of the last 6 hours,
  first and last contact at least an hour apart;
- the median gap between active minutes is 2 minutes or more (a gap of 1 is a
  connection held open, not a beacon);
- 80% of the gaps are within 20% (at least ±1 minute) of that median.

The alert gives the interval, how regular it is, the bytes and how much their
size varies (`beacon.bytes_cv`: near 0 means identical check-ins). Destinations
that 10 or more internal hosts reach are shared services and skipped.

Legitimate software beacons too: update checks, telemetry, and the firewall
itself (a FortiGate polls FortiGuard, AS40934, every two minutes). List what you
trust in `netflow_beacon_ignore`: CIDRs and AS numbers, comma separated, e.g.
`AS40934, 13.107.0.0/16`. A silence entry on the IoC whitelist, or a suppression
on the alert, also works for a single address.

Scans from the internet are not alerted on (an internet-facing firewall sees
them all day). Alerts go through the normal path: suppressions, the IoC
whitelist and the 30-minute dedup per title and source IP apply. Set a
threshold to 0 to turn that detection off, or `netflow_detection_enabled` to
`false` to turn off the exfiltration, scan, sweep and beaconing detections.

## Where flows show up elsewhere

| Place | What it shows |
|---|---|
| Alert detail (page and drawer) | a **Network flows** card for the alert's source IP and the IPs in its matched fields: bytes each way, peer count, threat-intel flows, a link to the host's flows over a window reaching back to the alert |
| Case detail | the same card for the IPs of the case's alerts and its indicators |
| Network pages | the agent behind an address (hostname under the IP, a link on the host page), from the addresses agents report |
| Retro-hunt | an IP hunt also searches `netflow-*`: every address that exchanged traffic with the IP, with bytes, services and first/last flow, and an alert per address (`Retro-hunt: IP <ip> Seen In Past Network Flows Of <host>`) when the hunt alerts. Blocking an IP starts this hunt as before |
| AI assistant | tools `network_flows` (one IP, or the addresses of an agent by hostname) and `network_overview` (top talkers, countries, threat-intel hits, NetFlow alerts) |
| Investigate AI | the same two tools, plus a few lines of flow activity for the case's IPs in its starting context; the C2, exfiltration and lateral-movement skills use them |

`GET /api/netflow/ip-activity?ip=&hours=` is the shared summary behind the
cards and tools (`server-api/app/services/netflow_activity.py`).

**Which agent has an address.** Agents report their own unicast addresses on
each heartbeat (agent >= 1.38; no loopback, link-local or multicast). For older
agents the address their heartbeats come from stands in, which is the NAT
address when the agent sits behind one. Stored in `agents.ip_addresses`.

## How real-time it is

A flow reaches the Network pages about 1-2 minutes after the connection: the
device exports it when it ends, or every `active-flow-timeout` while it lasts
(60 s above); the collector writes per minute; Elasticsearch makes it searchable
within 30 s; the pages refresh every minute. Threat-intel alerts follow the same
path; the volume and scan detections run every 5 minutes over the last 15 or 60.

## Retention

`retention_netflow_days` (default 30, 0 = keep forever): the collector deletes
whole daily indices older than that every 6 hours.

## Metrics

`netflow-collector` serves Prometheus metrics on port 8003:
`siem_netflow_packets_total{version}`, `siem_netflow_flows_total`,
`siem_netflow_docs_total`, `siem_netflow_dropped_total{reason}` (`unknown_exporter`,
`malformed`, `no_template`, `window_full`, `es_refused`, `es_backlog`),
`siem_netflow_templates`.

## FortiGate traffic logs vs NetFlow

A FortiGate that already sends traffic logs over syslog (`fortigate_traffic`
decoder) gives the same connection data plus policy, application and action,
but every session is a log line through the worker. On a busy firewall, prefer
NetFlow for volume (this page and its detections) and send only deny, UTM and
event logs over syslog.
