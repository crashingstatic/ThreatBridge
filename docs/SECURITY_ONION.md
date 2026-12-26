# Security Onion

ThreatBridge beside Security Onion 2.4: an analyst clicks an IP in SOC and gets the map around it, from Zeek's `conn` records in Elasticsearch (`event.dataset` `conn` or `zeek.conn`). It runs as a container on the manager.

Threat lines, attack paths, beacons, machines and accounts need [evidence files](CASE_FILES.md).

## Deploy on the manager

```bash
git clone <this repo> /opt/threatbridge && cd /opt/threatbridge

# 1. PKI (private CA). Keep certs/ca.key safe, offline if possible.
scripts/make-certs.sh ca
scripts/make-certs.sh server so-manager.example.internal 192.0.2.10
scripts/make-certs.sh client alice      # -> certs/alice.p12 (prompts for an export password); alice is the name others see

# 2. Config
cp deploy/threatbridge.env.example deploy/threatbridge.env && chmod 600 deploy/threatbridge.env
$EDITOR deploy/threatbridge.env         # ES user/pass (existing SO account), TB_SOC_URL

# 3. Build and run (host networking, read-only rootfs, all caps dropped)
SO_CA=/etc/pki/ca.crt deploy/run.sh
```

Each analyst imports their `.p12` into the browser and trusts `certs/ca.crt`. Then they browse to `https://<manager>:5443/`.

**Only a trusted network may reach the port,** and only trusted analysts may have a certificate:

- Anyone who can reach the port can block the service, without a certificate: 32 connections that begin a TLS handshake and stop there keep every request waiting until they close. Allow the port from the analysts' workstations only.
- Every analyst can change and delete what all of them share. The log says who did.
- One certificate can't be revoked. They last 825 days. To shut one analyst out, make a new CA and new certificates for everyone else.

## Add the SOC actions

Edit `securityonion/soc-actions.json`: replace `THREATBRIDGE_HOST` with the server cert's DNS name. Then add both entries to SOC's action list (SOC → Administration → Configuration; search for `actions`). After that, clicking an IP value in Alerts, Hunt or Dashboards offers *ThreatBridge: inbound (past)* and *ThreatBridge: outbound (future)*.

## Links to SOC

Right-click a connection → *Open connection in SOC dashboard* opens SOC Dashboards with every conversation between those two hosts, in either direction, up to the IOC time and within the time range. The map's filters don't go with it.

## Packets of a flow

Each flow in a connection's flow list has a **PCAP in SOC** link. It is SOC's own PCAP action (`/joblookup?esid=…&time=…`): SOC finds the connection log, has the sensor that saw it (`observer.name`) extract the packets, and shows them under the analyst's SOC login.

With a SOC API client, a **Download PCAP** button also appears: ThreatBridge has the sensor extract the packets through SOC's Connect API and hands the analyst the PCAP file.

1. This needs a Security Onion Pro licence with the API feature (2.4.120 or later) and Hydra enabled (SOC → Configuration → `hydra > enabled`).
2. Create the client in SOC → Administration → API Clients, with the permissions `events/read`, `jobs/read` and `jobs/write` only.
3. Put its ID and secret in `deploy/threatbridge.env` (`TB_SOC_CLIENT_ID`, `TB_SOC_CLIENT_SECRET`). `TB_SOC_CA` is the CA of SOC's certificate if it is not the one in `TB_ES_CA`. `TB_ES_VERIFY=false` doesn't turn off this check: only `TB_SOC_VERIFY=false` does.
4. A download waits for the sensor for up to `TB_PCAP_TIMEOUT` seconds (90). A job that takes longer may still finish in SOC; the message links to it. There are two downloads at once, over all analysts.

Anyone with a ThreatBridge client certificate can fetch PCAP through this API client.

## Partial answers

Elasticsearch may search only part of the records: a shard failed, a time limit was reached, a cluster was away. The map then says *The map may be incomplete* and why, for as long as it rests on such an answer, also in saved maps and the report. It says so, too, when no index has the name or a field of the name set in the configuration, and names the setting. Two sensors that both saw a connection each record it, so its flows count twice; its details name the sensors.

## Things to verify on your install

Deployment on a live Security Onion install has **not been tested**. These points came from memory of SO 2.4 and need checking:

1. **Where custom SOC actions are configured** in your 2.4.x release, and the `{:soc_timestamp}` placeholder in the action link. If the timestamp doesn't come through, the map falls back to "now".
2. **Whether SOC Dashboards accepts `@timestamp:[* TO "…"]`** in the `q=` URL parameter. The Dashboards time picker also still applies, so widen it to cover the history you want. Set `TB_PIVOT_TIME_CLAUSE=false` to drop the clause.
3. **`event.dataset` values** for Zeek conn logs (`TB_DATASETS`, default `conn,zeek.conn`). Also `TB_ES_INDEX` (default `logs-*`). The map says so if no record or index has the names set.
4. **The CA that signed Elasticsearch's cert** (`SO_CA`, default `/etc/pki/ca.crt`).
5. **The host firewall:** port 5443/tcp must be allowed from analyst workstations in SO's firewall configuration.
6. **Which existing SO Elasticsearch account to reuse.** It needs read access to the conn indices (`read` also covers the check of field names). A dedicated read-only role would limit the blast radius if the env file leaks.
7. **The fields the flow list reads:** `source.port`, `network.transport`, `event.duration` (seconds), `client.packets` + `server.packets`, and `client.ip_bytes` + `server.ip_bytes`. Values that are missing show as blank. Override with `TB_FIELD_SPORT`, `TB_FIELD_PROTO`, `TB_FIELD_DURATION`, `TB_FIELD_PACKETS` and `TB_FIELD_BYTES` (comma-separated, summed).
8. **Whether SOC Dashboards accepts `@timestamp:["…" TO "…"]` and `["…" TO *]`,** which pivots carry when a time range is set.
9. **The Zeek DNS records** (`event.dataset` `dns`, `dns.query.name`, `dns.resolved_ip`; taken from Security Onion's 2.4 ingest parser). The question name must be a keyword field: names are matched exactly and case-insensitively, `*.suffix` with a wildcard query.
10. **The PCAP links:** *PCAP in SOC* uses the same `/joblookup` link as SOC's own PCAP action. *Download PCAP* follows SOC's Connect API as published in its source (token, `/connect/joblookup/`, `/connect/job/{id}`, `/connect/stream/{id}`); it was tested against a stand-in, not a real SOC.
11. **Refused connections** are left out, unless a filter says `refused`, by Zeek's `connection.state` `REJ` (`TB_FIELD_CONN_STATE`). The field name is from Security Onion's 2.4 ingest pipeline (`zeek.conn`); whether it is indexed as keyword or text isn't known, so a `match` query is used, which finds it either way.
12. **Protocols** come from Zeek's `service` as Security Onion stores it, `network.protocol` (`TB_FIELD_SERVICE`; from the same pipeline). It must be aggregatable (a keyword field): if it isn't, expanding a host fails with an Elasticsearch error, and `TB_FIELD_SERVICE=` (empty) turns protocols off.
13. **Filters in Security Onion mode:** protocols are matched with `term` and `wildcard` queries on `network.protocol` with `case_insensitive` (Elasticsearch 7.10 and later); `packets` and `bytes` with a Painless script query adding up the packet and byte fields, which Security Onion's Elasticsearch must allow; `src`/`dst`/`host` CIDRs with `term` on the ip fields; `time` as `epoch_millis` ranges on `@timestamp`.
14. **The sensor's name and Zeek's connection ID:** `observer.name` (`TB_FIELD_SENSOR`) and `log.id.uid` (`TB_FIELD_UID`). If the index lacks them, connections show no sensors, and flows with the same time and ports may come in another order on each page.
