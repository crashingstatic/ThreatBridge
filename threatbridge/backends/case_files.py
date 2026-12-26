"""A case opened: its evidence files read into the store, or the store of an earlier run used again."""
import fcntl
import logging
import os
import sqlite3
import tempfile
import threading
import time
from contextlib import contextmanager

from .. import filters, hashing, kept, sources
from ..graph import build_graph
from ..model import Stopped
from ..names import HostNames
from ..progress import Progress, duration, counted
from ..query import fmt_time, parse_window
from ..sources import clocks, dhcp, logons, netflow
from ..sources.unread import named
from ..sources.values import shown
from ..store import FlowStore, NotAStore
from ..work import LONG, Answers
from .common import tag_of
from .spans import TIME_SLACK, utc

log = logging.getLogger(__name__)

# A task projected to take longer than LONG_TASK seconds asks first, saying how long (owner,
# 2026-11-25; D37). Building a case is projected from its first CHECK_AFTER seconds of reading:
# the whole build takes up to BUILD_FACTOR times its reading (measured: 1.7 for a capture, 1.3
# for a Zeek conn log).
LONG_TASK = LONG
CHECK_AFTER = 10.0
BUILD_FACTOR = 1.7
MAX_CLOCKS = 200      # sources the API lists with what is known of their clocks
MAX_UNREAD = 200      # files, and reasons, the API lists of what wasn't read


class CaseFiles:
    """A case, from its evidence files.

    The flows go into a SQLite store (store.py) and a DiGraph of host pairs and flow start
    times (graph.py). With `cfg.case_db` set, the store is kept in that file and reused when
    the evidence files are unchanged; otherwise it lives in a temporary directory.
    """

    GRAPHS_KEPT = 4   # filtered graphs kept for reuse (D17)
    ANSWERS_KEPT = 8  # the last searches' answers (D43)

    def __init__(self, cfg, flows=None, dns=None, progress=None, leases=None, events=None, confirm=None, go_on=None):
        """`confirm(seconds)`, if given, is asked whether to go on when building the case is
        projected to take more than LONG_TASK seconds more; without it, a warning says so.
        `go_on(text)`, if given, is asked whether to go on without the evidence `text` lists, which
        can't be read; without it, that is an error unless cfg.skip_unreadable."""
        self.cfg, self.flags = cfg, filters.flag_limits(cfg)
        self.confirm, self.go_on = confirm, go_on
        self.read_as_utc = []                      # DHCP logs in a local time nobody named
        self._tmp = None
        self._graphs, self._searches = Answers(self.GRAPHS_KEPT), Answers(self.ANSWERS_KEPT)      # D43
        self._hashing, self._hashing_lock = None, threading.Lock()
        path = cfg.case_db
        if not path:
            self._tmp = tempfile.TemporaryDirectory(prefix="threatbridge-")
            path = os.path.join(self._tmp.name, "case.db")
        self.store = FlowStore(path)
        self.progress = progress or Progress()
        t = time.monotonic()
        self.hosts = {}                            # the analyst's own names (D28)
        if cfg.hosts_file:
            try:
                self.hosts = logons.read_hosts(cfg.hosts_file)
            except OSError as e:
                raise sources.SourceError(f"TB_HOSTS_FILE: can't read {cfg.hosts_file} ({e.strerror})")
        with _build_lock(cfg.case_db):
            if flows is not None:   # given directly (tests, scripts)
                self.dns = dns or {}
                held = dhcp.holdings(leases or [])
                claims = [c for rec in (events or []) for c in logons.claims_of(rec, "events")]
                self._write(flows, [], held, self._labeller(claims, held))
                self.graph = build_graph((f.src, f.dst, f.start, f.end) for f in flows if not f.state)
            else:
                self._load(cfg.case_paths, cfg.read_workers or os.cpu_count() or 1)
        self.unread = self.store.unread()
        self.clocks = self.store.clocks()
        # How far the wrong way round two times on a path may be (D42).
        self.slack = max(TIME_SLACK, clocks.tolerance(self.clocks, parse_window(cfg.clock_tolerance).total_seconds()))
        self.leases = {}
        for h in self.store.leases():               # who held each address when (D27)
            self.leases.setdefault(h[0], []).append(h)
        self.names = HostNames(self.hosts, self.leases, self.dns)
        self.flow_count, first, last = self.store.stats()
        self.span = (utc(first), utc(last)) if self.flow_count else None
        log.info("case ready: %d flows, %d hosts, %d host pairs, %d names in DNS answers, in %.1fs",
                 self.flow_count, self.graph.number_of_nodes(), self.graph.number_of_edges(),
                 len(self.dns), time.monotonic() - t)

    def _labeller(self, claims, held):
        """What writes the logon labels (D28) once the flows are stored; None without claims."""
        if not claims:
            return None
        names = logons.Names(held, self.dns, self.hosts)
        tolerance = parse_window(self.cfg.logon_tolerance).total_seconds()
        return lambda *flows: logons.match(claims, names, *flows, tolerance)

    def _files(self, evidence):
        """(path, size) of the evidence files in a manifest, without the settings and the hosts file."""
        names = self.cfg.hosts_file and os.path.abspath(self.cfg.hosts_file)
        return [(p, size) for p, size, _ in evidence if not p.startswith(hashing.SETTING) and p != names]

    def _load(self, paths, workers):
        kept.check_place(self.cfg)
        unread = sources.Unread()
        found = sources.find(paths, unread, kept.own_files(self.cfg))
        files = sources.manifest(found)
        evidence = list(files)
        if self.cfg.hosts_file:                    # a changed hosts file rebuilds the case too
            try:
                st = os.stat(self.cfg.hosts_file)
            except OSError as e:
                raise sources.SourceError(f"TB_HOSTS_FILE: can't read {self.cfg.hosts_file} ({e.strerror})")
            evidence.append((os.path.abspath(self.cfg.hosts_file), st.st_size, st.st_mtime_ns))
        # The settings that change what is stored rebuild the case too.
        zone = self.cfg.dhcp_timezone or "UTC"
        if not self.cfg.dhcp_timezone:
            self.read_as_utc = [p for p in found["dhcp"] if dhcp.in_local_time(p)]
        if self.read_as_utc:
            log.warning("TB_DHCP_TIMEZONE isn't set: the server's local times in these DHCP logs are read as UTC:\n%s",
                        "\n".join(f"  {shown(p)}" for p in self.read_as_utc))
        evidence += [(f"setting TB_DHCP_TIMEZONE={zone}", 0, 0),
                     (f"setting TB_LOGON_TOLERANCE={self.cfg.logon_tolerance}", 0, 0)]
        if self.store.matches(evidence) and not netflow.now_readable(self.store.unread()):
            before = self.store.unread()
            self._ask([i for i in unread.to_ask() if i not in before])
            now = unread.items + [i for i in before if i.reading]
            if now != before:
                self.store.set_unread(now)
            log.info("reusing %s: the evidence files are unchanged", self.store.path)
            self.dns = self.store.dns()
        else:
            if self.cfg.case_db:
                kept.check_case(self.cfg, self._files(self.store.made_from()), self._files(evidence))
            self._ask(unread.to_ask())
            looked = len(unread.items)
            self.dns, observations, claims, found_clocks = {}, [], [], []
            tz = dhcp.timezone_named(zone)
            total = sum(size for _, size, _ in files)
            with self.progress.stage(f"Reading {len(files)} evidence file(s)", total) as stage:
                flows = sources.read(found, self.dns, workers, self._projected(stage, total), observations, tz, claims,
                                     unread, found_clocks)
            failed = [i for i in unread.items[looked:] if i.whole]
            if {i.file for i in failed}.issuperset(found["pcap"] + found["nfcapd"] + found["zeek"]):
                raise sources.SourceError(f"no captures, NetFlow or connection logs can be read:\n{named(failed)}")
            self._ask(unread.to_ask(looked))
            held = dhcp.holdings(dhcp.named(observations))
            self._write(flows, evidence, held, self._labeller(claims, held), unread.items, found_clocks)
            del flows
        n = self.store.stats()[0]
        with self.progress.stage("Building the graph", n) as stage:
            self.graph = build_graph(counted(self.store.pairs(), stage))

    def _ask(self, items):
        """Ask whether to go on without the evidence in `items` (unread.NotRead); Stopped if not."""
        if not items or self.cfg.skip_unreadable:
            return
        if self.go_on is None:
            raise sources.SourceError(f"evidence that can't be read:\n{named(items)}\n"
                                      "--skip-unreadable (TB_SKIP_UNREADABLE=1) goes on without it")
        if not self.go_on(named(items)):
            raise Stopped("evidence can't be read")

    def _projected(self, stage, total, clock=time.monotonic):
        """`stage`, telling it what is read, and once CHECK_AFTER seconds have gone by, asking
        (self.confirm) whether to go on if the whole build is projected to take more than
        LONG_TASK seconds; Stopped if not."""
        start, state = clock(), {"done": 0, "asked": False}

        def check(amount=0, note=None):
            nonlocal start, total
            stage(amount, note)
            if amount < 0:                          # that much is to be read again (progress.Stage)
                start, total, amount = clock(), -amount, 0
                state.update(done=0, asked=False)
            state["done"] += amount
            elapsed = clock() - start
            if state["asked"] or not total or not state["done"] or elapsed < CHECK_AFTER:
                return
            state["asked"] = True
            projected = elapsed * total / state["done"] * BUILD_FACTOR
            if projected <= LONG_TASK:
                return
            left = projected - elapsed
            if hasattr(stage, "clear"):
                stage.clear()                       # the progress line, before a question or warning
            if self.confirm is not None and not self.confirm(left):
                raise Stopped(f"building the case would have taken about {duration(left)} more")
            log.warning("building the case will take about %s more", duration(left))
        return check

    def _write(self, flows, evidence, leases=(), labeller=None, unread=(), found_clocks=()):
        try:
            self.store.write(flows, self.dns, evidence, self.progress, leases, labeller, unread, found_clocks)
        except NotAStore as e:
            raise sources.SourceError(str(e))
        except sqlite3.Error as e:
            raise sources.SourceError(f"{self.store.path}: can't write the case database ({e})")

    def evidence_estimate(self):
        """How long hashing the evidence files would take now: {"total": bytes, "seconds"},
        0 when their digests are known and the files unchanged (hashing.estimate)."""
        with self._hashing_lock:
            current = self._hashing
        if current is not None and not current.stale():
            report = current.report()
            if report["done"]:
                return {"total": report["total"], "seconds": 0.0}
            return {"total": report["total"], "seconds": report["left"] or 0.0}
        return hashing.estimate(self.store.evidence())

    def evidence(self):
        """The evidence files with their SHA-256, hashed in the background on the first ask
        (hashing.py): ask again until "done"."""
        with self._hashing_lock:
            if self._hashing is None or self._hashing.stale():
                self._hashing = hashing.Hashing(self.store.evidence()).start()
            return self._hashing.report()

    def evidence_tag(self):
        """Another for any other file, but the same wherever the files are: a map is of the case still when
        it is opened on another machine."""
        files = sorted((os.path.basename(p), size) for p, size in self._files(self.store.evidence()))
        return tag_of(files or [self.flow_count, *map(fmt_time, self.span or ())])

    def summary(self):
        return {
            "flows": self.flow_count,
            **self.store.stopped(),
            "hosts": self.graph.number_of_nodes(),
            "start": fmt_time(self.span[0]) if self.span else None,
            "end": fmt_time(self.span[1]) if self.span else None,
            "dns_names": len(self.dns),
            "leases": sum(map(len, self.leases.values())),
            "dhcp_read_as_utc": self.read_as_utc,
            "logons": self.store.logon_count(),
            "clocks": {"tolerance": round(self.slack, 6), "corrected": sum(c.corrected for c in self.clocks),
                       "groups": len({c.group for c in self.clocks}), "total": len(self.clocks),
                       "list": [c._asdict() for c in clocks.by_group(self.clocks)[:MAX_CLOCKS]]},
            "unread": {"files": sum(i.whole for i in self.unread),
                       "in_part": len({i.file for i in self.unread if not i.whole}), "total": len(self.unread),
                       "list": [{"file": i.file, "reason": i.reason, "count": i.count, "whole": i.whole}
                                for i in self.unread[:MAX_UNREAD]]},
        }


@contextmanager
def _build_lock(db_path):
    """With a shared case database (gunicorn starts several workers), one process builds it at
    a time; the others wait, then find it built and reuse it."""
    if not db_path:
        yield
        return
    try:
        fh = open(db_path + ".lock", "a")
    except OSError as e:
        raise sources.SourceError(f"{db_path}: can't use this case database ({e.strerror})")
    with fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)
