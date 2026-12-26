# Settings

Environment variables, read at start-up. In the container they are in `deploy/threatbridge.env`.

| Variable | Default | |
|---|---|---|
| `TB_BACKEND` | `elastic` | `elastic` (Security Onion), `case` (files), `demo` |

## Evidence files

| Variable | Default | |
|---|---|---|
| `TB_CASE_PATHS` | – | files/directories, separated by `:` |
| `TB_CASE_DB` | – (temporary) | SQLite file for the flows, reused while the evidence is unchanged; marks, excludes and saved maps are in `<file>.work` |
| `TB_SKIP_UNREADABLE` | `false` | go on without evidence files and folders that can't be read (`--skip-unreadable`). Unset, start-up asks; where nobody can answer, it stops |
| `TB_READ_WORKERS` | `0` (one per CPU) | evidence files read at once, in worker processes; `1` reads one at a time |
| `TB_NFDUMP` | `nfdump` | nfdump binary for nfcapd files |
| `TB_CLOCK_TOLERANCE` | `5s` | how far apart the clocks of two sources may be that share no connections to tell it from; `0s`: none |
| `TB_LOGON_TOLERANCE` | `2m` | how far apart in time a Windows Security event and the flow it labels may be |
| `TB_HOSTS_FILE` | – | a hosts file (`address name ...`) naming hosts that Windows events name; it comes before DHCP and the capture's DNS answers |
| `TB_DHCP_TIMEZONE` | – (`UTC`) | the time zone Windows DHCP server audit logs are written in (their server's local time), an IANA name such as `America/Chicago` |
| `TB_BEACON_SCORE` / `TB_BEACON_MIN` | `0.8` / `10` | a source, destination, port and protocol whose flows score at least this (0 to 1) over at least this many flows is a beacon |
| `TB_LONG_CONNECTION` | `1h` | a flow lasting this long or more is long |

## The map

| Variable | Default | |
|---|---|---|
| `TB_INTERNAL_NETS` | `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16,fc00::/7,fe80::/10` | the client's own networks: inside hosts, as *Who talked to* lists them |
| `TB_WINDOW` / `TB_MAX_WINDOW` | `24h` / `30d` | the toolbar's *Window* to begin with, and the most it may be |
| `TB_LIMIT` / `TB_MAX_LIMIT` | `50` / `200` | the toolbar's *N* to begin with, and the most it may be |
| `TB_RARE_SCAN_CAP` | `10000` | most peers counted for *Fewest connections*, *Most bytes* and, where needed, *Most connections* (Security Onion) |
| `TB_THREAT_HOPS` / `TB_THREAT_MAX_HOSTS` | `6` / `300` | threat line and attack path limits |
| `TB_MAX_PATHS` | `500` | paths listed between two hosts |
| `TB_LIVE_DNS` / `TB_DNS_TTL` / `TB_DNS_TIMEOUT` | `true` / `300` / `2` | live lookups of domain names on the exclude list |

## Marks, exclude list and saved maps

| Variable | Default | |
|---|---|---|
| `TB_WORK_DIR` | the start folder; `/data` (container) | where marks, excludes and saved maps are kept (`compromised.json`, `exclude.json`, `sessions`), and the log of their changes (`changes.jsonl`), in Security Onion mode, and for a case without `TB_CASE_DB` |
| `TB_EXCLUDE_FILE` | – | a file to use for the exclude list instead, whatever the case |
| `TB_COMPROMISED_FILE` | – | the same for the marks |
| `TB_SESSIONS_DIR` | – | the same for the saved maps (a folder, one JSON file each) |

## Elasticsearch (Security Onion)

| Variable | Default | |
|---|---|---|
| `TB_ES_URL` / `TB_ES_USER` / `TB_ES_PASS` | `https://localhost:9200` | Elasticsearch |
| `TB_ES_CA` / `TB_ES_VERIFY` | – / `true` | TLS verification for Elasticsearch |
| `TB_ES_TIMEOUT` | `30` | seconds per Elasticsearch request |
| `TB_ES_INDEX` | `logs-*` | the indices searched |
| `TB_DATASETS` | `conn,zeek.conn` | `event.dataset` of the connection records; empty = no dataset filter |
| `TB_FIELD_SRC/DST/TS/DPORT/DATASET` | ECS names | the source, destination, time, destination port and dataset |
| `TB_FIELD_SPORT/PROTO/DURATION` | `source.port` / `network.transport` / `event.duration` | flow list |
| `TB_FIELD_PACKETS` / `TB_FIELD_BYTES` | `client.packets,server.packets` / `client.ip_bytes,server.ip_bytes` | flow list; the fields are summed. Bytes each way need two fields: the client's, then the server's |
| `TB_FIELD_SERVICE` | `network.protocol` | Zeek's `service`: the protocols it recognized, for the map's protocol filter; empty = all unknown |
| `TB_FIELD_COMMUNITY_ID` | `network.community_id` | the Community ID Zeek recorded, shown in the flow list; empty, or missing from a record = worked out from the flow |
| `TB_FIELD_SENSOR` / `TB_FIELD_UID` | `observer.name` / `log.id.uid` | the sensor that recorded a connection, and Zeek's ID of it, which puts flows of the same time in order; empty = not used |
| `TB_FIELD_CONN_STATE` | `connection.state` | Zeek's `conn_state`: records of refused connections (`REJ`) are left out unless a filter says `refused`; empty = keep them |
| `TB_DNS_DATASETS` | `dns,zeek.dns` | Zeek DNS records, for domain names on the exclude list; empty = no dataset filter |
| `TB_FIELD_DNS_QUERY` / `TB_FIELD_DNS_IP` | `dns.query.name` / `dns.resolved_ip` | their question name and answer addresses |

## SOC (Security Onion)

| Variable | Default | |
|---|---|---|
| `TB_SOC_URL` / `TB_SOC_PATH` | `https://securityonion` / `/#/dashboards?q={query}` | pivot target; also SOC's PCAP job links |
| `TB_SOC_CLIENT_ID` / `TB_SOC_CLIENT_SECRET` | – | SOC API client (Security Onion Pro): ThreatBridge downloads a flow's PCAP itself |
| `TB_SOC_CA` / `TB_SOC_VERIFY` | `TB_ES_CA` / `true` | TLS verification for SOC |
| `TB_PCAP_TIMEOUT` | `90` | seconds to wait for a sensor to extract a flow's PCAP |
| `TB_PIVOT_TIME_CLAUSE` | `true` | bound pivots at the IOC time and the time range |

## The server

| Variable | Default | |
|---|---|---|
| `TB_HOST` | `127.0.0.1` | listening address of `python -m threatbridge` (gunicorn binds all) |
| `TB_PORT` | `5443` (gunicorn) / `5055` (`python -m threatbridge`) | listening port |
| `TB_TOKEN` | – (new at each start) | `python -m threatbridge`: the login token, at least 20 characters |
| `TB_ALLOWED_HOSTS` | – | `python -m threatbridge`: names the `Host` header may carry besides `localhost`, `127.0.0.1`, `[::1]` and the listening address |
| `TB_TLS_CERT` / `TB_TLS_KEY` / `TB_TLS_CLIENT_CA` | `/certs/…` | mTLS (gunicorn) |
| `TB_WORKERS` | `2` | gunicorn worker processes; each loads its own copy of a case |
