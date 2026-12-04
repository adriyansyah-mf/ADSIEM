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

FortiGate (FortiOS 7.x):

```
config system netflow
    config collectors
        edit 1
            set collector-ip <SIEM IP>
            set collector-port 2055
        next
    end
end
config system interface
    edit "port1"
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

## What is stored

One document per (group, exporter, source IP, destination IP, protocol,
service port) per minute: `bytes`, `packets`, `flows`, OR-ed `tcp_flags`,
`direction`. NetFlow is one-way, so a TCP session is two documents. The
service port is the lower of the two ports, so a request and its response share
the same port (443) and ephemeral client ports do not multiply documents.

`direction` compares both sides against private/loopback/link-local ranges:
`outbound` (internal → internet), `inbound`, `internal`, `external` (transit).

A minute holds at most 200,000 summaries; beyond that, flows are counted as
dropped (`siem_netflow_dropped_total{reason="window_full"}`). If Elasticsearch is
down, up to 30 minutes of summaries are held and retried.

## Detections

Every 5 minutes, as Elasticsearch aggregations:

| Alert | Condition (setting) | Severity / MITRE |
|---|---|---|
| `[NetFlow] Large outbound transfer from <ip>` | an internal host sent more than `netflow_exfil_mb` (1024) MB to the internet in the last hour | high · T1048 |
| `[NetFlow] Port scan: <ip> reached N ports on <host>` | an internal host reached `netflow_scan_ports` (100) ports of one host in 15 minutes | medium · T1046 |
| `[NetFlow] Host sweep: <ip> reached N hosts on port P` | an internal host reached `netflow_sweep_hosts` (50) hosts on one port in 15 minutes | medium · T1046 |

Scans from the internet are not alerted on (an internet-facing firewall sees
them all day). Alerts go through the normal path: suppressions, the IoC
whitelist and the 30-minute dedup per title and source IP apply. Set a
threshold to 0 to turn that detection off, or `netflow_detection_enabled` to
`false` to turn them all off.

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
