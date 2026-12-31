# ThreatBridge

A map of who talked to whom, for working out how an attacker got in and where they went.

Start from one suspicious address and a time. The map draws the hosts that connected to it before, and those it connected to after. Expand any of them, mark the ones you know are compromised, and ThreatBridge finds every path between them that fits in time.

It reads either:

- **evidence files,** after the fact: packet captures (pcap, pcapng), NetFlow (nfcapd), Zeek logs, DHCP logs and Windows Security event logs; or
- **Security Onion 2.4,** live: Zeek's connection records in its Elasticsearch, opened from an alert in SOC.

Threat lines, attack paths, beacons, accounts and machine names need evidence files.

## Quick start with evidence files

```bash
uv sync --no-default-groups                                 # the locked packages (uv: https://docs.astral.sh/uv/)
uv run python -m threatbridge --case /cases/incident-42/    # files or directories, in any mix
```

Open the address it prints when ready (`http://127.0.0.1:5055/?token=...`). Enter an IP and, if you know it, a time. NetFlow files need [nfdump](https://github.com/phaag/nfdump).

| Option | |
|---|---|
| `--db FILE` | keep the parsed flows and reuse them while the evidence is unchanged |
| `--yes` | don't ask before a build that will take more than 5 minutes |
| `--skip-unreadable` | go on without files that can't be read, instead of asking |

No evidence at hand? `TB_BACKEND=demo uv run python -m threatbridge` shows made-up data.

## Quick start with Security Onion

ThreatBridge runs as a container on the manager. Analysts log in with client certificates. [docs/SECURITY_ONION.md](docs/SECURITY_ONION.md) has the steps. **It hasn't been tested on a live Security Onion install;** the same document lists what to check.

## Documents

| | |
|---|---|
| [Using the map](docs/MAP.md) | Expanding, marking, threat lines, attack paths, filters, the exclude list, the report |
| [Evidence files](docs/CASE_FILES.md) | What is read and how, clocks, storage, login, speed |
| [Security Onion](docs/SECURITY_ONION.md) | Deployment, SOC actions, packet downloads, what to check |
| [Settings](docs/SETTINGS.md) | Every `TB_*` environment variable |
| [HTTP API](docs/API.md) | For scripts and other tools; also as OpenAPI at `/api/openapi.json` |
| [Development](docs/DEVELOPMENT.md) | Tests, layout of the code, dependencies, releases |
| [Requirements](docs/REQUIREMENTS.md) | What it has to do and the status of each; [why it works as it does](docs/DECISIONS.md) |
| [Results](docs/RESULTS.md) | How well it finds attacks, measured; [trying it on a closed case](docs/PILOT.md) |
| [Manual tests](docs/TEST_PLAN.md) | What automated tests can't check; [a test range for it](docs/TEST_RANGE_PROMPT.md) |
| [Prior art](docs/PRIOR_ART.md) | Papers and tools that do something similar |

## License

MIT. Cytoscape.js is MIT licensed; see `threatbridge/static/vendor/cytoscape.LICENSE`.
