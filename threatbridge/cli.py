"""The command line: ThreatBridge on the analyst's own machine (python -m threatbridge)."""
import argparse
import logging
import os
import secrets
import sys

from .app import create_app
from .backends import CaseBackend
from .config import Config
from .local import MIN_TOKEN, LocalAccess
from .model import SourceError, Stopped
from .progress import ask_to_skip, ask_to_wait
from .query import ValidationError

log = logging.getLogger("threatbridge")


def _parser():
    p = argparse.ArgumentParser(description="ThreatBridge temporal connection map")
    p.add_argument("--host", default=os.environ.get("TB_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("TB_PORT", "5055")))
    p.add_argument("--demo", action="store_true", help="use the fake demo backend")
    p.add_argument("--case", nargs="+", metavar="PATH",
                   help="post-mortem mode: evidence files or directories (pcap, pcapng, nfcapd, Zeek, DHCP and Windows event logs)")
    p.add_argument("--db", metavar="FILE",
                   help="keep the case's flows in this SQLite file and reuse it next time "
                        "while the evidence is unchanged (default: temporary); marks, excludes and "
                        "saved maps are kept beside it, in FILE.work")
    p.add_argument("--yes", action="store_true",
                   help="build the case without asking, even when it will take more than 5 minutes")
    p.add_argument("--skip-unreadable", action="store_true",
                   help="go on without evidence files and folders that can't be read, without asking")
    p.add_argument("--no-login", action="store_true",
                   help="serve without the login token (anyone who can reach the port can read "
                        "and change the shared lists)")
    return p


def _settings(a):
    """The environment's settings, with what the command line says instead."""
    cfg = Config.from_env()
    if a.demo:
        cfg.backend = "demo"
    if a.case:
        cfg.backend, cfg.case_paths = "case", a.case
    if a.db:
        cfg.case_db = a.db
    if a.skip_unreadable:
        cfg.skip_unreadable = True
    return cfg


def main():
    p = _parser()
    a = p.parse_args()
    logging.basicConfig(level=logging.INFO)
    cfg, token = _settings(a), None
    if not a.no_login:
        if cfg.token and len(cfg.token) < MIN_TOKEN:
            p.exit(2, f"error: TB_TOKEN must be at least {MIN_TOKEN} characters\n")
        token = cfg.token or secrets.token_urlsafe(32)
    local = LocalAccess.serving(a.host, a.port, cfg.allowed_hosts, token)
    try:
        backend = CaseBackend(cfg, confirm=None if a.yes else ask_to_wait,
                              go_on=ask_to_skip if sys.stdin.isatty() else None) if cfg.backend == "case" else None
        app = create_app(cfg, backend, local=local)
    except Stopped:
        p.exit(0, "Stopped.\n")
    except (SourceError, ValidationError) as e:
        p.exit(2, f"error: {e}\n")
    if a.host.strip() not in ("127.0.0.1", "localhost", "::1", "[::1]"):
        log.warning("listening on %s over plain HTTP: other machines can reach it. The names they use must "
                    "be in TB_ALLOWED_HOSTS.", a.host)
    if token is None:
        log.warning("login is off (--no-login): anyone who can reach port %d can read and change the "
                    "shared lists", a.port)
    print(f"\nThreatBridge is ready. Open {local.url(a.host, a.port)}\n", file=sys.stderr, flush=True)
    app.run(host=a.host, port=a.port)
