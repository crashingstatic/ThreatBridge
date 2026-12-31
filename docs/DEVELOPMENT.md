# Development

```bash
uv sync --all-groups                                       # the locked packages, test and lint tools included
uv run python -m pytest
TB_BACKEND=demo uv run python -m threatbridge --port 5055  # made-up data, plain HTTP; open the address it prints
TB_PERF=1 uv run python -m pytest -s tests/test_perf.py    # speed: 1.25M flows, and a busy week; about 2 minutes
uv run python -m threatbridge.apidoc                       # after changing the API: writes threatbridge/openapi.json
uv run python -m pyflakes threatbridge evaluation tests && uv run bandit -q -ll -r threatbridge evaluation && uv run actionlint
npm ci && npx playwright install chromium                  # for the browser tests (tests/ui_*.mjs)
```

The nfcapd test needs `nfdump` (`apt install nfdump`); without it, it is skipped locally. The browser tests run as in `.github/workflows/ci.yml`, job *UI tests*.

Before changing behaviour: write the requirement in [REQUIREMENTS.md](REQUIREMENTS.md), then a test that fails, then the code. A requirement is *Done* once it was run against the real thing, otherwise *Unverified*. API answers in the tests are checked against `threatbridge/openapi.json`, so a new field or status goes in `threatbridge/apidoc.py` first.

To try gunicorn without TLS, start it from another folder with `PYTHONPATH` set to the repository.

## Layout

| Path | |
|---|---|
| `threatbridge/sources/` | Reading evidence. `finding.py` finds the files, `reading.py` reads them; a module for each format (`pcap.py`, `pcapng.py`, `netflow.py`, `zeek.py`, `dhcp.py`, `logons.py`); `clocks.py` compares the sources' clocks; `workers.py` reads several at once; `unread.py` keeps what couldn't be read |
| `threatbridge/model.py` | `Flow`, one connection, and what else the readers give |
| `threatbridge/store.py`, `graph.py` | The flows in SQLite; the graph of them, one edge for each pair of hosts |
| `threatbridge/analysis.py` | Searches in time order: threat lines, attack paths, suspect flows |
| `threatbridge/protocols.py`, `beacons.py`, `names.py`, `communityid.py` | Which protocol a connection carries; beacons; machine names; Community IDs |
| `threatbridge/filters.py` | Filter expressions: read, matched in Python, and as SQL and Elasticsearch queries |
| `threatbridge/query.py`, `soc.py` | Checking what is asked; Elasticsearch and SOC queries; SOC's Connect API for packets |
| `threatbridge/backends/` | What the map asks, answered by a case (`case_files.py` opens it, `case.py` queries it), by Elasticsearch (`elastic.py`) or with made-up data (`demo.py`) |
| `threatbridge/compromised.py`, `excludes.py`, `sessions.py` | What analysts share: marks, the exclude list, saved maps. `jsonstore.py` lets several workers write one file, `kept.py` says where a case's are, `history.py` logs each change |
| `threatbridge/domains.py` | Domain names on the exclude list |
| `threatbridge/web/` | The HTTP API, a module for each part; `asked.py` reads a request, `limits.py` holds the limits, `server.py` holds what every request goes through |
| `threatbridge/local.py` | The login and the Host check of `python -m threatbridge` |
| `threatbridge/app.py`, `cli.py`, `config.py` | The Flask app; `python -m threatbridge`; the settings |
| `threatbridge/progress.py`, `work.py`, `hashing.py` | Progress of long tasks; searches that several requests share, and that stop when nobody waits; the evidence files' SHA-256 |
| `threatbridge/apidoc.py` | The API's requests and answers as pydantic models, which `openapi.json` is made from; for development only |
| `threatbridge/static/` | The page. `app.js` loads the parts in `js/`; `state.js` holds what they share. Cytoscape.js is in `vendor/`, so that it works without a network |
| `evaluation/` | Measuring how well attacks are found |
| `deploy/`, `scripts/`, `securityonion/` | The container's start script and settings; certificates; the SOC actions |

## Measuring detection

How well the map finds an attack, from the indicators an analyst would have:

- injected attack chains on a synthetic office case: `uv run python -m evaluation.measure`; `tests/test_detection.py` holds floors on it;
- LANL 2015's labelled red-team movement: `uv run python -m evaluation.lanl flows.txt.gz redteam.txt.gz`.

Results are in [RESULTS.md](RESULTS.md). To try it on a closed case of your own, see [PILOT.md](PILOT.md).

## Mutation testing

[mutmut](https://github.com/boxed/mutmut) makes small changes to the code (a `<` becomes `<=`, a `continue` a `break`, an argument `None`) and checks that some test fails for each. Settings are in `setup.cfg`.

```bash
pip install mutmut
mutmut run --max-children 4 'threatbridge.sources.zeek*'   # one module; all 23,000 changes take more than a day
mutmut results                                             # the survivors; `mutmut show <name>` for one
```

Run it on what you change. A survivor isn't a gap yet: mutmut runs only the tests it saw calling a function, and misses those that share a prepared case. Before writing a test, run the module's test files against it, in mutmut's copy:

```bash
cd mutants && MUTANT_UNDER_TEST=<name> python -m pytest -x -q tests/test_zeek.py
```

Survivors that need no test change only text (log messages, help, the case of SQL keywords), speed (caches, searches cut short, worker processes), the demo backend's made-up data, or nothing (a tie between equal choices, a default nobody relies on).

The last full run, in December 2026, made 21,492 changes to `threatbridge/`; the tests catch about 92% of them.

## CI

`.github/workflows/ci.yml` runs on every pull request, and on every push to `master`:

| Job | Checks |
|---|---|
| Unit tests | pytest on Python 3.11, 3.12 and 3.13, with a real nfcapd file. The documents, the env example and the SOC actions must agree with the code, and every API answer with the OpenAPI document |
| Performance | 1.25M flows built within 5 minutes, and the interactive queries timed on a busy case |
| Lint | `shellcheck` on the shell scripts, `actionlint` on the workflows, `pyflakes` on the Python |
| Security scan | `pip-audit` on the locked packages, `bandit` on the code |
| Docker build + mTLS | Builds and starts the container with its own certificates. A browser or script without one, or with one from elsewhere, must be refused |
| UI tests | Headless Chromium, seven scripts. Each fails on an unexpected console error or question; screenshots are kept as an artifact. `tests/js_coverage.mjs` lists what of the page's script none of them ran |

| Browser test | |
|---|---|
| `ui_smoke.mjs` | Made-up data: the toolbar and its address, a map opened as a SOC action would, links to SOC, the exclude list, messages |
| `ui_case.mjs` | A case from `tests/make_case.py`: threat lines, marks, attack paths, paths between two hosts, domain names, the report |
| `ui_actions.mjs` | Errors, menus, the details panel, saved maps, answers that come late or out of order, resizing |
| `ui_marks.mjs` | Marks and filters: what is hidden, how it looks, a second analyst, *Share*, the CSV export |
| `ui_list.mjs` | The list of connections, names, outside addresses, widths |
| `ui_groups.mjs` | Ordinary clients drawn as one |
| `ui_onion.mjs` | Security Onion mode against a stand-in for Elasticsearch and SOC (`tests/fake_onion.py`) |

CI can't reach a real Security Onion: tests SO-01 to SO-07 in [TEST_PLAN.md](TEST_PLAN.md) are for that.

## Dependencies

Everything installed is pinned, `tests/test_supply_chain.py` fails if anything isn't, and Dependabot proposes updates weekly.

- **Python packages:** `pyproject.toml` lists them as ranges, `uv.lock` holds the exact versions and their hashes. The container and CI install only from the lock file (`uv sync --frozen`). After changing `pyproject.toml`, run `uv lock`. Without uv: `uv export --frozen --no-default-groups --no-emit-project -o requirements.txt`, then `pip install --require-hashes -r requirements.txt`.
- **Playwright,** for the browser tests: `package.json` and `package-lock.json` (`npm ci`).
- **The container's base images:** by digest in the `Dockerfile`.
- **GitHub Actions:** by commit hash, each with its release in a comment.

## Releases

A tag `v<version>`, matching `version` in `pyproject.toml`, makes `.github/workflows/release.yml` run all of CI on that commit and, if every check passes, publish a GitHub release with:

- the source as `threatbridge-<version>.tar.gz` and `.zip`;
- `threatbridge-<version>-requirements.txt`: the locked Python packages with their hashes, for pip;
- `SHA256SUMS`;
- a Sigstore signature (`.sigstore.json`) for each of these, made keylessly through GitHub's identity for this repository's release workflow;
- a build provenance attestation for each, kept by GitHub.

No container image is published; build it from the source (`deploy/run.sh`).

To verify a download, either of:

```bash
gh attestation verify threatbridge-0.1.0.tar.gz --repo crashingstatic/ThreatBridge

pip install sigstore
sigstore verify identity threatbridge-0.1.0.tar.gz \
  --bundle threatbridge-0.1.0.tar.gz.sigstore.json \
  --cert-identity https://github.com/crashingstatic/ThreatBridge/.github/workflows/release.yml@refs/tags/v0.1.0 \
  --cert-oidc-issuer https://token.actions.githubusercontent.com
```

and `sha256sum -c SHA256SUMS` for the sums.
