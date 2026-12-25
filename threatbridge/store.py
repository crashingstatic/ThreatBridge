"""Flow records in SQLite: the detail behind each graph edge (counts, ports, timings).

The graph (graph.py) keeps only host pairs and flow start times; anything that needs the
flows themselves asks the store. The file is a derived cache of the evidence: it records
which files it was built from, so a case can be reopened without re-reading them.

A new one is built beside the file and takes its place when it is whole, so a build that is
killed changes nothing, and a server that has the old one open goes on using that.
"""
import json
import os
import sqlite3
import threading
from contextlib import suppress

from . import beacons
from .filters import in_network
from .model import STATES, Flow
from .progress import QUIET, counted
from .sources.clocks import Clock
from .sources.unread import NotRead
from .sources.values import as_name
from .work import stoppable

VERSION = "16"  # changes when flows are read or scored differently, so older stores are rebuilt
_SCHEMA = """
CREATE TABLE flow (src TEXT, dst TEXT, sport INTEGER, dport INTEGER, proto TEXT,
                   start_ts REAL, end_ts REAL, packets INTEGER, bytes INTEGER, source TEXT,
                   service TEXT, state TEXT, bytes_sent INTEGER, bytes_received INTEGER);
CREATE TABLE carries (service TEXT, name TEXT);   -- each protocol a flow's service lists
CREATE TABLE dns (name TEXT, ip TEXT, first_ts REAL, last_ts REAL);
CREATE TABLE beacon (src TEXT, dst TEXT, dport INTEGER, proto TEXT, connections INTEGER, first_ts REAL,
                     last_ts REAL, interval REAL, jitter REAL, size_jitter REAL, score REAL);
CREATE TABLE lease (ip TEXT, mac TEXT, name TEXT, from_ts REAL, until_ts REAL, sources TEXT);
CREATE TABLE logon (src TEXT, dst TEXT, start_ts REAL, sport INTEGER, dport INTEGER, proto TEXT, account TEXT,
                    event INTEGER, logon_type INTEGER, at REAL, host TEXT, source TEXT);
CREATE TABLE evidence (path TEXT, size INTEGER, mtime_ns INTEGER);
CREATE TABLE unread (file TEXT, reason TEXT, count INTEGER, whole INTEGER, ask INTEGER, reading INTEGER);
CREATE TABLE clock (name TEXT, files INTEGER, linked INTEGER, reference INTEGER, behind REAL, behind_last REAL,
                    shared INTEGER, agreeing INTEGER, spread REAL, corrected INTEGER);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
"""
_INDEXES = """
CREATE INDEX flow_pair ON flow (src, dst, start_ts, end_ts, state);
CREATE INDEX flow_stopped ON flow (state) WHERE state <> '';
CREATE INDEX flow_stopped_from ON flow (src, dst, start_ts, end_ts) WHERE state <> '';
CREATE INDEX flow_stopped_to ON flow (dst, src, start_ts, end_ts) WHERE state <> '';
"""
MANY = 5000        # flows read in one row, where all of them are (FlowStore.pairs)
_INSERT_UNREAD = "INSERT INTO unread VALUES (?,?,?,?,?,?)"
_BEACON_INDEX = "CREATE INDEX beacon_group ON beacon (src, dst, dport, proto);"
_TABLES = {"flow", "carries", "dns", "beacon", "lease", "logon", "evidence", "unread", "clock", "meta"}
_FAR = 1e18  # seconds
_COLUMNS = "f.src, f.dst, f.sport, f.dport, f.proto, f.start_ts, f.end_ts, f.packets, f.bytes, f.source, f.service, " \
    "f.state, f.bytes_sent, f.bytes_received"
# The bytes of flows; NULL when none of them says (model.Flow).
_VOLUME = "sum(CASE WHEN f.bytes > 0 OR f.bytes_sent IS NOT NULL OR f.bytes_received IS NOT NULL THEN f.bytes END)"
# First and last start, bytes, destination ports and protocols per peer, for flows between a host and its
# peers (one JSON array parameter) open at some time in a span.
_DETAILS = ("SELECT f.{peer}, min(f.start_ts), max(f.start_ts), {volume}, f.dport, f.proto, f.service, count(*) FROM flow AS f "
            "WHERE f.{host} = ? AND f.{peer} IN (SELECT value FROM json_each(?)) AND f.start_ts <= ? AND f.end_ts >= ? "
            "AND ({where}) "
            "GROUP BY f.{peer}, f.dport, f.proto, f.service")

# Which of a host's clients made a flow to it, open at some time in a span, that carries an account.
_WITH_ACCOUNTS = ("SELECT value FROM json_each(?) AS j WHERE EXISTS (SELECT 1 FROM logon AS l CROSS JOIN flow AS f "
                  "ON f.src = l.src AND f.dst = l.dst AND f.start_ts = l.start_ts AND f.sport IS l.sport "
                  "AND f.dport IS l.dport AND f.proto = l.proto WHERE l.src = j.value AND l.dst = ? "
                  "AND f.start_ts <= ? AND f.end_ts >= ? AND ({}))")

# Only their bytes.
_VOLUMES = ("SELECT f.{peer}, {volume} FROM flow AS f WHERE f.{host} = ? AND f.{peer} IN (SELECT value FROM json_each(?)) "
            "AND f.start_ts <= ? AND f.end_ts >= ? AND ({where}) GROUP BY f.{peer}")

# Count, first/last start, last end, bytes, destination ports and protocols of the flows src -> dst that
# were open at some time in a JSON array of [end of the one before, lo, hi] intervals (_intervals).
# A flow counts in the first interval it was open in: it had started by the end of that one, not
# of the one before. CROSS JOIN keeps the intervals as the outer loop, so each one is a range
# search on the flow_pair index.
_OPEN = ("AND f.start_ts > json_extract(j.value, '$[0]') AND f.start_ts <= json_extract(j.value, '$[2]') "
         "AND f.end_ts >= json_extract(j.value, '$[1]') AND ({})")
_IN_INTERVALS = "FROM json_each(?) AS j CROSS JOIN flow AS f WHERE f.src = ? AND f.dst = ? " + _OPEN
_EDGE_COUNT = "SELECT count(*) " + _IN_INTERVALS
_EDGE = ("SELECT f.dport, f.proto, f.service, count(*), min(f.start_ts), max(f.start_ts), max(f.end_ts), " + _VOLUME + " " +
         _IN_INTERVALS + " GROUP BY f.dport, f.proto, f.service")
_EDGE_ROWS = f"SELECT {_COLUMNS} " + _IN_INTERVALS + " ORDER BY f.start_ts, f.rowid LIMIT ? OFFSET ?"
# The accounts on those flows (D28), each once.
_EDGE_ACCOUNTS = ("SELECT DISTINCT l.account FROM json_each(?) AS j CROSS JOIN flow AS f JOIN logon AS l "  # nosec B608 (constants)
                  "ON l.src = f.src AND l.dst = f.dst AND l.start_ts = f.start_ts AND l.sport IS f.sport "
                  "AND l.dport IS f.dport AND l.proto = f.proto WHERE f.src = ? AND f.dst = ? " + _OPEN +
                  " ORDER BY l.account")


def _where(where):
    """(SQL, parameters) of a filter on the flows (columns as "f.<name>"); None: every flow
    that wasn't stopped (model.STATES).
    The SQL is filters.to_sql's (and backends.CaseBackend._where's): column names and
    placeholders only, every value a bound parameter, so putting it in a query is safe."""
    return where or ("f.state = ''", [])


def _intervals(intervals):
    """Sorted disjoint [(lo, hi), ...] as the JSON parameter of _OPEN. JSON has no infinity: an open
    end becomes a far-off time."""
    out, before = [], -2 * _FAR
    for lo, hi in intervals:
        out.append([before, max(lo, -_FAR), min(hi, _FAR)])
        before = out[-1][2]
    return json.dumps(out)


def _ports_and_protocols(rows):
    """({dport: count} of the TCP/UDP flows, sorted protocols) from (dport, proto, service, n)."""
    ports, protocols = {}, set()
    for dport, proto, service, n in rows:
        if proto in ("tcp", "udp"):
            ports[dport] = ports.get(dport, 0) + n
        protocols.update(service.split(","))
    return ports, sorted(protocols)


def _kept(path):
    """A file's path as the evidence table keeps it, to be opened again: its bytes, if they aren't text."""
    return path if as_name(path) == path else os.fsencode(path)


class NotAStore(Exception):
    """The file is some other SQLite database, or no database."""


def _connect(path, **options):
    conn = sqlite3.connect(path, **options)
    conn.create_function("ip_in_net", 2, in_network, deterministic=True)   # filters.py
    return stoppable(conn)


class FlowStore:
    def __init__(self, path):
        """The store in the file `path`, as it is when it is first read or written."""
        self.path, self._first = path, None
        self._start_over()

    def _start_over(self):
        if self._first is not None:
            self._first.close()
        self._local = threading.local()  # one connection per thread
        self._first = self._file = None  # the first connection, and which file it opened
        self._opening = threading.Lock()

    def _on_disk(self):
        """Which file has the store's name now; None if there is none."""
        with suppress(OSError):
            st = os.stat(self.path)
            return st.st_dev, st.st_ino
        return None

    def _db(self):
        conn = getattr(self._local, "conn", None)
        if conn is None:
            with self._opening:
                if self._first is None:
                    # Without Python's cache of statements, which two threads could fill in at once.
                    self._first = _connect(self.path, check_same_thread=False, cached_statements=0)
                    self._file = self._on_disk()
                    conn = self._first
            if conn is None and self._on_disk() == self._file:
                conn = _connect(self.path)
            if conn is None or self._on_disk() != self._file:
                # Another start built the case anew: this one keeps to the file it read, which only
                # its first connection still has. Threads may share it (SQLite's default, "serialized").
                conn = self._first
            self._local.conn = conn
        return conn

    # ---- building ---------------------------------------------------------------------

    def write(self, flows, dns, evidence, progress=None, leases=(), logons=None, unread=(), clocks=()):
        """Replace the file with one that holds `flows`, the passive DNS map, the DHCP holdings
        (dhcp.holdings), the evidence manifest [(path, size, mtime_ns)], what of the evidence
        wasn't read (`unread`: unread.NotRead) and its sources' clocks (clocks.Clock). `logons`, if given,
        is called with flows_between and flows_from_port once the flows are in, and gives the logon
        labels (logons.match). `progress` (see progress.py) shows how far it has got."""
        self._may_replace()
        path = os.path.realpath(self.path)
        new = path + ".new"
        with suppress(FileNotFoundError):
            os.remove(new)                 # of a build that was killed
        self._start_over()
        db = self._local.conn = _connect(new)
        try:
            self._fill(db, flows, dns, evidence, progress or QUIET, leases, logons, unread, clocks)
            db.close()
            with open(new, "rb+") as fh:   # whole on disk before it takes the old one's place
                os.fsync(fh.fileno())
            with suppress(FileNotFoundError):
                os.chmod(new, os.stat(path).st_mode & 0o7777)
            os.replace(new, path)
        except BaseException:
            db.close()
            with suppress(FileNotFoundError):
                os.remove(new)
            raise
        finally:
            self._start_over()

    def _may_replace(self):
        """NotAStore if the file that is there now is something else than a store."""
        if not os.path.exists(self.path):
            return
        try:
            tables = {name for (name,) in self._db().execute("SELECT name FROM sqlite_master WHERE type='table'")}
        except sqlite3.OperationalError:   # e.g. locked: a database, but not one to touch now
            raise
        except sqlite3.DatabaseError:      # some other kind of file, or a damaged one
            tables = {"?"}
        if tables - _TABLES:
            raise NotAStore(f"{self.path} is not a ThreatBridge case database, or it is damaged; not overwriting it")

    def _fill(self, db, flows, dns, evidence, progress, leases, logons, unread, clocks):
        db.execute("PRAGMA journal_mode=OFF")  # if the build is interrupted, the file goes
        db.execute("PRAGMA synchronous=OFF")
        db.executescript(_SCHEMA)
        with db, progress.stage("Saving the flows", len(flows)) as stage:
            db.executemany("INSERT INTO flow VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           ((f.src, f.dst, f.sport, f.dport, f.proto, f.start, max(f.start, f.end), f.packets,
                             f.bytes, as_name(f.source), f.service, f.state, f.bytes_sent, f.bytes_received)
                            for f in counted(flows, stage)))
            db.executemany("INSERT INTO carries VALUES (?,?)",
                           [(service, name) for (service,) in db.execute("SELECT DISTINCT service FROM flow").fetchall()
                            for name in service.split(",")])
            db.executemany("INSERT INTO dns VALUES (?,?,?,?)",
                           ((name, ip, t[0], t[1]) for name, seen in dns.items()
                            for ip, t in seen.items()))
            db.executemany("INSERT INTO lease VALUES (?,?,?,?,?,?)",
                           ((ip, mac, name, start, until, json.dumps([as_name(s) for s in sources]))
                            for ip, mac, name, start, until, sources in leases))
            db.executemany("INSERT INTO evidence VALUES (?,?,?)", ((_kept(path), size, at) for path, size, at in evidence))
            db.executemany(_INSERT_UNREAD, unread)
            db.executemany("INSERT INTO clock VALUES (?,?,?,?,?,?,?,?,?,?)", ((as_name(name), *rest) for name, *rest in clocks))
        with progress.stage("Indexing the flows"):
            db.executescript(_INDEXES)
        with db, progress.stage("Scoring beacons", len(flows)) as stage:
            rows = db.execute("SELECT src, dst, dport, proto, start_ts, bytes FROM flow WHERE state = '' "
                              "ORDER BY src, dst, dport, proto, start_ts")
            db.executemany("INSERT INTO beacon VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                           ((src, dst, dport, proto, n, first, last, s["interval"], s["jitter"], s["size_jitter"],
                             s["score"]) for src, dst, dport, proto, n, first, last, s
                            in beacons.groups(counted(rows, stage))))
            db.execute(_BEACON_INDEX)
        if logons is not None:
            with db, progress.stage("Matching logons"):
                db.execute("CREATE INDEX flow_port ON flow (src, dst, sport)")      # for this only
                labels = list(logons(self.flows_between, self.flows_from_port))      # reads the flows: before writing
                db.execute("DROP INDEX flow_port")
                db.executemany("INSERT INTO logon VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", ((*label, as_name(source)) for *label, source in labels))
                db.execute("CREATE INDEX logon_flow ON logon (src, dst, start_ts)")
        with db:
            db.execute("INSERT INTO meta VALUES ('version', ?)", (VERSION,))

    def set_unread(self, items):
        with self._db() as db:
            db.execute("DELETE FROM unread")
            db.executemany(_INSERT_UNREAD, items)

    def matches(self, evidence):
        """True if the store was built from exactly these files, unchanged."""
        if not os.path.exists(self.path):
            return False
        try:
            db = self._db()
            version = db.execute("SELECT value FROM meta WHERE key='version'").fetchone()
            built = self.evidence()
        except sqlite3.DatabaseError:  # empty, foreign or older file
            return False
        return version == (VERSION,) and sorted(built) == sorted(map(tuple, evidence))

    def made_from(self):
        """The evidence manifest of the case in the file, whichever version made it; [] if it holds none."""
        if not os.path.exists(self.path):
            return []
        try:
            return self.evidence()
        except sqlite3.DatabaseError:
            return []

    # ---- reading ----------------------------------------------------------------------

    def _at_once(self, query, params, columns, reals=()):
        """The rows of a query with that many columns, read in one. The database lets other threads compute at every
        row, and each may take its turn (work.TURN): beside two searches, 500 connections' activity took 24 s and not
        0.2. `reals`: the columns that aren't whole numbers or text; quote() writes one so that it is read back as the same."""
        names = [f"c{i}" for i in range(columns)]
        each = ", ".join(f"quote({c})" if i in reals else c for i, c in enumerate(names))
        [(found,)] = self._db().execute(f"WITH r({', '.join(names)}) AS ({query}) "      # nosec B608 (the callers' own)
                                        f"SELECT json_group_array(json_array({each})) FROM r", params)
        return [tuple((None if v == "NULL" else float(v)) if i in reals else v for i, v in enumerate(row)) for row in json.loads(found)]

    def pairs(self, where=None):
        """(src, dst, start, end) for every flow, or those `where` (see _where) selects.

        MANY to a row of the database's, for the reason given in _at_once(): with a search running, or two analysts'
        new filters, a million rows waited for a million turns, which took minutes and not seconds."""
        sql, params = _where(where)
        rows = self._db().execute(
            "SELECT group_concat(f.src), group_concat(f.dst), group_concat(quote(f.start_ts)), group_concat(quote(f.end_ts)) "  # nosec B608 (_where)
            f"FROM flow AS f WHERE {sql} GROUP BY f.rowid / {MANY}", params)
        for src, dst, starts, ends in rows:
            yield from zip(src.split(","), dst.split(","), map(float, starts.split(",")), map(float, ends.split(",")))

    def beacons(self, lo, hi, min_connections, min_score):
        """The scored groups (beacons.py) with at least `min_connections` flows and a score of at
        least `min_score`, active within [lo, hi], best first: (src, dst, dport, proto, flows,
        first start, last start, interval, jitter, size jitter, score)."""
        return self._at_once(
            "SELECT src, dst, dport, proto, connections, first_ts, last_ts, interval, jitter, size_jitter, score "
            "FROM beacon WHERE connections >= ? AND score >= ? AND last_ts >= ? AND first_ts <= ? "
            "ORDER BY score DESC, connections DESC, src, dst, dport",
            (min_connections, min_score, max(lo, -_FAR), min(hi, _FAR)), 11, reals=range(5, 11))

    def long_connections(self, seconds, lo, hi, where):
        """Host pairs with flows lasting at least `seconds` that were open in [lo, hi] and pass
        `where`, the longest first: (src, dst, such flows, longest, first start, last start)."""
        sql, params = _where(where)
        query = ("SELECT f.src, f.dst, count(*), max(f.end_ts - f.start_ts), min(f.start_ts), max(f.start_ts) "  # nosec B608 (_where)
                 f"FROM flow AS f WHERE f.end_ts - f.start_ts >= ? AND f.end_ts >= ? AND f.start_ts <= ? AND ({sql}) "
                 "GROUP BY f.src, f.dst ORDER BY max(f.end_ts - f.start_ts) DESC, f.src, f.dst")
        return self._db().execute(query, (seconds, max(lo, -_FAR), min(hi, _FAR), *params)).fetchall()

    def flows_between(self, src, dst, lo, hi):
        """(start, sport, dport, proto) of every flow src -> dst that started in [lo, hi] and
        wasn't stopped."""
        return self._db().execute("SELECT start_ts, sport, dport, proto FROM flow WHERE src = ? AND dst = ? "
                                  "AND start_ts BETWEEN ? AND ? AND state = ''", (src, dst, lo, hi)).fetchall()

    def flows_from_port(self, src, dst, sport, lo, hi):
        """(start, sport, dport, proto) of every flow src -> dst from the port `sport` that was open at
        some time in [lo, hi] and wasn't stopped."""
        return self._db().execute("SELECT start_ts, sport, dport, proto FROM flow WHERE src = ? AND dst = ? "
                                  "AND sport = ? AND start_ts <= ? AND end_ts >= ? AND state = ''",
                                  (src, dst, sport, hi, lo)).fetchall()

    def logons(self, src, dst, lo, hi):
        """The logon labels (logons.match) of the flows src -> dst that started in [lo, hi]:
        (start, sport, dport, proto, account, event, logon type, time, host, source), by start."""
        return self._db().execute(
            "SELECT start_ts, sport, dport, proto, account, event, logon_type, at, host, source FROM logon "
            "WHERE src = ? AND dst = ? AND start_ts BETWEEN ? AND ? ORDER BY start_ts, at", (src, dst, lo, hi)).fetchall()

    def logons_open(self, src, dst, lo, hi):
        """(start, sport, dport, proto, account, event) of the logon labels of the flows src -> dst
        that were open at some time in [lo, hi]."""
        return self._db().execute(
            "SELECT l.start_ts, l.sport, l.dport, l.proto, l.account, l.event FROM logon AS l WHERE l.src = ? AND l.dst = ? "
            "AND l.start_ts <= ? AND EXISTS (SELECT 1 FROM flow AS f WHERE f.src = l.src AND f.dst = l.dst "
            "AND f.start_ts = l.start_ts AND f.sport IS l.sport AND f.dport IS l.dport AND f.proto = l.proto "
            "AND f.end_ts >= ?) ORDER BY l.start_ts, l.at", (src, dst, hi, lo)).fetchall()

    def logon_count(self):
        return self._db().execute("SELECT count(*) FROM logon").fetchone()[0]

    def evidence(self):
        """The evidence manifest the case was built from: [(path, size, mtime_ns)], by path."""
        return [(os.fsdecode(path), size, at) for path, size, at in self._db().execute("SELECT path, size, mtime_ns FROM evidence ORDER BY path")]

    def unread(self):
        """What of the evidence wasn't read: [unread.NotRead], in the order it was found."""
        return [NotRead(file, reason, count, bool(whole), bool(ask), bool(reading)) for file, reason, count, whole, ask, reading
                in self._db().execute("SELECT * FROM unread ORDER BY rowid")]

    def clocks(self):
        """The evidence's sources and what is known of their clocks: [clocks.Clock]."""
        return [Clock(name, files, group, bool(reference), *found, bool(corrected)) for name, files, group, reference, *found, corrected
                in self._db().execute("SELECT * FROM clock ORDER BY rowid")]

    def leases(self):
        """The DHCP holdings: [(ip, mac, name, from, until or None, [sources])], by address and time."""
        return [(ip, mac, name, start, until, json.loads(sources)) for ip, mac, name, start, until, sources
                in self._db().execute("SELECT * FROM lease ORDER BY ip, from_ts")]

    def dns(self):
        out = {}
        for name, ip, first, last in self._db().execute("SELECT * FROM dns"):
            out.setdefault(name, {})[ip] = [first, last]
        return out

    def stats(self):
        """(flow count, earliest start, latest end) of the flows that weren't stopped."""
        return self._db().execute("SELECT count(*), min(start_ts), max(end_ts) FROM flow WHERE state = ''").fetchone()

    def stopped(self):
        """{state: how many flows} for each of model.STATES."""
        found = dict(self._db().execute("SELECT state, count(*) FROM flow WHERE state <> '' GROUP BY state"))
        return {state: found.get(state, 0) for state in STATES}

    def stopped_span(self, host):
        """(first start, last end) of a host's flows that were stopped; (None, None) if it has none."""
        return self._db().execute("SELECT min(first), max(last) FROM ("
                                  "SELECT min(start_ts) AS first, max(end_ts) AS last FROM flow WHERE src = ? AND state <> '' UNION ALL "
                                  "SELECT min(start_ts), max(end_ts) FROM flow WHERE dst = ? AND state <> '')", (host, host)).fetchone()

    def stopped_peers(self, host, direction, lo, hi):
        """How many peers have a flow into ("in") or out of ("out") `host`, open in [lo, hi], that was stopped."""
        host_col, peer_col = ("dst", "src") if direction == "in" else ("src", "dst")
        return self._db().execute(f"SELECT count(DISTINCT {peer_col}) FROM flow WHERE {host_col} = ? AND {peer_col} <> ? "  # nosec B608
                                  "AND state <> '' AND start_ts <= ? AND end_ts >= ?", (host, host, hi, lo)).fetchone()[0]

    def details(self, host, direction, peers, lo, hi, where=None):
        """{peer: (first start, last start, bytes (None: not known), {dport: count} of TCP/UDP flows, sorted protocols)} for
        flows into ("in") or out of ("out") `host` from/to the given peers, open in [lo, hi]."""
        rows = {peer: [] for peer in peers}
        if peers:
            sql, params = _where(where)
            host_col, peer_col = ("dst", "src") if direction == "in" else ("src", "dst")
            query = _DETAILS.format(host=host_col, peer=peer_col, volume=_VOLUME, where=sql)
            for peer, *row in self._at_once(query, (host, json.dumps(list(peers)), hi, lo, *params), 8, reals=(1, 2)):
                rows[peer].append(row)
        return {peer: (min(r[0] for r in found), max(r[1] for r in found),
                       sum(r[2] or 0 for r in found) if any(r[2] is not None for r in found) else None,
                       *_ports_and_protocols(r[3:] for r in found))
                for peer, found in rows.items() if found}

    def volumes(self, host, direction, peers, lo, hi, where=None):
        """{peer: bytes (None: not known)} for flows into ("in") or out of ("out") `host` from/to the given peers,
        open in [lo, hi]."""
        sql, params = _where(where)
        host_col, peer_col = ("dst", "src") if direction == "in" else ("src", "dst")
        query = _VOLUMES.format(host=host_col, peer=peer_col, volume=_VOLUME, where=sql)
        return dict(self._at_once(query, (host, json.dumps(list(peers)), hi, lo, *params), 2))

    def with_accounts(self, host, clients, lo, hi, where=None):
        """Those of `clients` with a flow to `host`, open in [lo, hi], that carries an account (D28)."""
        sql, params = _where(where)
        return {ip for (ip,) in self._at_once(_WITH_ACCOUNTS.format(sql), (json.dumps(list(clients)), host, hi, lo, *params), 1)}

    def edge(self, src, dst, intervals, where=None):
        """(count, first start, last start, last end, bytes (None: not known), {dport: count} of
        TCP/UDP flows, sorted protocols) for flows src -> dst that were open in the disjoint intervals [(lo, hi), ...]."""
        sql, params = _where(where)
        rows = self._at_once(_EDGE.format(sql), (_intervals(intervals), src, dst, *params), 8, reals=(4, 5, 6))
        if not rows:
            return 0, None, None, None, None, {}, []
        counts, first, last, end, volumes = zip(*(row[3:] for row in rows))
        known = [v for v in volumes if v is not None]
        return sum(counts), min(first), max(last), max(end), sum(known) if known else None, *_ports_and_protocols(row[:4] for row in rows)

    def edge_accounts(self, src, dst, intervals, where=None):
        """The accounts (D28) on the flows src -> dst that were open in the intervals, sorted."""
        sql, params = _where(where)
        rows = self._db().execute(_EDGE_ACCOUNTS.format(sql), (_intervals(intervals), src, dst, *params))  # nosec B608 (_where)
        return [account for (account,) in rows]

    def edge_flows(self, src, dst, intervals, where=None, limit=-1, offset=0):
        """The flows src -> dst that were open in the intervals, oldest first."""
        sql, params = _where(where)
        rows = self._db().execute(_EDGE_ROWS.format(sql), (_intervals(intervals), src, dst, *params, limit, offset))
        return [Flow(*row) for row in rows]

    def count(self, src, dst, intervals, where=None):
        """How many flows src -> dst were open in the intervals."""
        sql, params = _where(where)
        return self._db().execute(_EDGE_COUNT.format(sql), (_intervals(intervals), src, dst, *params)).fetchone()[0]

    def flows(self, src, dst, lo, hi, offset, limit, where=None, within=None):
        """One page of the flows src -> dst that were open in [lo, hi] (and, if given, in the
        intervals `within` of it), oldest first."""
        intervals = [(lo, hi)] if within is None else [
            (max(a, lo), min(b, hi)) for a, b in within if max(a, lo) <= min(b, hi)]
        return self.edge_flows(src, dst, intervals, where, limit, offset)

    def activity(self, src, dst, lo, hi, intervals, origin, width, where=None):
        """{i: how many flows src -> dst were open at some time in the i-th `width` seconds from
        `origin`}, of those open in the intervals; what is outside [lo, hi] counts as at its ends."""
        sql, params = _where(where)
        out = {}
        for first, last, n in self._at_once(
                "SELECT CAST((min(max(f.start_ts, ?), ?) - ?) / ? AS INTEGER) AS a, "  # nosec B608 (_where)
                "CAST((max(min(f.end_ts, ?), ?) - ?) / ? AS INTEGER) AS b, "
                "count(*) " + _IN_INTERVALS.format(sql) + " GROUP BY a, b",
                (lo, hi, origin, width, hi, lo, origin, width, _intervals(intervals), src, dst, *params), 3):
            for i in range(first, last + 1):
                out[i] = out.get(i, 0) + n
        return out

    def spans(self, src, dst, lo, hi, where=None):
        """(start, end) of the flows src -> dst that were open in [lo, hi], in any order. In one row, as in pairs()."""
        sql, params = _where(where)
        starts, ends = self._db().execute(
            "SELECT group_concat(quote(f.start_ts)), group_concat(quote(f.end_ts)) "  # nosec B608 (_where)
            f"FROM flow AS f WHERE f.src = ? AND f.dst = ? AND f.start_ts <= ? AND f.end_ts >= ? AND ({sql})",
            (src, dst, hi, lo, *params)).fetchone()
        return zip(map(float, starts.split(",")), map(float, ends.split(","))) if starts else ()

    def protocols(self, lo, hi, where=None):
        """{protocol: how many flows carry it} of the flows that were open in [lo, hi]."""
        sql, params = _where(where)
        out = {}
        for service, n in self._db().execute(
                f"SELECT f.service, count(*) FROM flow AS f WHERE f.end_ts >= ? AND f.start_ts <= ? AND ({sql}) "  # nosec B608 (_where)
                "GROUP BY f.service", (max(lo, -_FAR), min(hi, _FAR), *params)):
            for name in service.split(","):
                out[name] = out.get(name, 0) + n
        return out

    def find(self, src, dst, start, sport, dport, proto):
        """[(row id, start, end)] of the flows a mark names, unless they were stopped: `start` as flow lists show it, to the
        millisecond (rounded down)."""
        return self._db().execute(
            "SELECT rowid, start_ts, end_ts FROM flow WHERE src = ? AND dst = ? AND start_ts >= ? AND start_ts < ? "
            "AND sport = ? AND dport = ? AND proto = ? AND state = ''",
            (src, dst, start - 1e-6, start + 0.001, sport, dport, proto)).fetchall()

    def flow_at(self, src, dst, t, where=None):
        """The last flow src -> dst to start of those open at `t` (and that `where` selects)."""
        sql, params = _where(where)
        row = self._db().execute(
            f"SELECT {_COLUMNS} FROM flow AS f WHERE f.src = ? AND f.dst = ? AND f.start_ts <= ? "  # nosec B608 (_where)
            f"AND f.end_ts >= ? AND ({sql}) ORDER BY f.start_ts DESC, f.rowid LIMIT 1", (src, dst, t, t, *params)).fetchone()
        return Flow(*row) if row else None
