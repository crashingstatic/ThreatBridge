"""Evidence readers: packet captures (pcap, pcapng), nfdump (nfcapd) files and Zeek conn logs
-> Flow records; Zeek dns logs -> DNS answers; DHCP logs -> who held which address when
(dhcp.py); Windows Security event logs -> logon claims (logons.py)."""
import logging
import os
import re
from dataclasses import replace
from functools import partial

from ..model import SourceError
from . import clocks, dhcp, files, logons, netflow, pcapfile, pcapng, zeek
from .pcap import merge_dns, read_pcaps
from .unread import Failed, Unread, attempt, named, size_of
from .values import shown
from .workers import in_order

__all__ = ["SourceError", "Unread", "find", "manifest", "read"]

log = logging.getLogger(__name__)

KINDS = ("pcap", "nfcapd", "dhcp", "events", "zeek", "zeek_dns")
_NFCAPD_MAGIC = bytes.fromhex("0ca5")  # 0xA50C, little-endian
_ARCHIVES = {b"BZh": "bzip2", b"\xfd7zXZ\0": "xz", b"\x28\xb5\x2f\xfd": "zstd", b"\x04\x22\x4d\x18": "lz4",
             b"PK\3\4": "zip", b"7z\xbc\xaf\x27\x1c": "7-Zip", b"Rar!": "RAR"}
# Names evidence usually has: one that can't be read is asked about, unlike a stray note.
_LIKELY = re.compile(r"\.(pcap|pcapng|cap|dmp|evtx)\d*(\.gz)?$|^nfcapd\.\d|^(conn|dns|dhcp)[._-].*(log|json)|"
                     r"^DhcpV?6?SrvLog|^dhcpd6?\.leases", re.I)
UNKNOWN = "not a pcap, pcapng, nfcapd, Zeek log, DHCP log or Windows event log file"
UNUSED = "a Zeek log ThreatBridge doesn't use"


def _kind(head):
    """One of KINDS, "zeek_other" (a Zeek log not used), or None, from the first bytes of what a
    file holds."""
    if head[:4] in pcapfile.MAGICS or head[:4] == pcapng.MAGIC:      # both read by pcap.py
        return "pcap"
    if head[:2] == _NFCAPD_MAGIC:
        return "nfcapd"
    if dhcp.kind(files.text(head)):
        return "dhcp"
    if logons.kind(head):
        return "events"
    return {"conn": "zeek", "dns": "zeek_dns", "other": "zeek_other"}.get(zeek.kind(head))


def _looked_at(path):
    """(kind, first bytes, problem) of a file: `problem` is why it can't be read as evidence."""
    try:
        with files.File(path) as f:
            head = f.read(dhcp.SNIFF) or b""
            compressed, problem = f.compressed, f.problem
    except OSError as e:
        return None, b"", f"can't be opened ({e.strerror})"
    kind = _kind(head)
    archive = next((name for magic, name in _ARCHIVES.items() if head.startswith(magic)), None)
    if head[257:262] == b"ustar":
        archive = "tar"
    if not head:
        problem = problem or "empty"
    elif archive:
        problem = f"a {archive} archive: unpack it first"
    elif kind == "nfcapd" and compressed:
        problem = "a compressed nfcapd file: unpack it first"
    elif kind == "nfcapd" and os.path.basename(path).startswith("nfcapd.current."):   # by a running nfcapd
        problem = "nfcapd is still being written to; use the files it has already rotated"
    else:
        problem = None if kind else problem or UNKNOWN
    return kind, head, problem


def _files(paths, unread, own=()):
    """(path, named itself) for each file, walking folders, and folders linked to, each once
    (hidden files and folders left out, and the paths in `own`, which aren't evidence)."""
    walked, own = set(), {os.path.realpath(p) for p in own}

    def failed(error):
        unread.failed(error.filename, error)
    for path in map(str, paths):
        if not os.path.isdir(path):
            if not os.path.lexists(path):
                raise SourceError(f"{path}: no such file or directory")
            yield path, True
            continue
        for folder, inside, names in os.walk(path, onerror=failed, followlinks=True):
            real = os.path.realpath(folder)
            if real in walked:
                inside.clear()
                continue
            walked.add(real)
            inside[:] = sorted(d for d in inside if not d.startswith(".") and os.path.join(real, d) not in own)
            for name in sorted(names):
                if not name.startswith(".") and os.path.join(real, name) not in own:
                    yield os.path.join(folder, name), False


def _not_a_file(path):
    """Why there is no file to open at a path that exists; None if there is one."""
    if os.path.isfile(path):
        return None
    return "a pipe, socket or device, not a file" if os.path.exists(path) else "a link to nothing"


def find(paths, unread=None, own=()):
    """{kind: [path, ...]} for each of KINDS: the evidence files under `paths`, each once however
    many times it is named (directly, through its folder, or through a link), or copied.
    What can't be read goes in `unread` (unread.py); without it, that is an error (SourceError)
    where the analyst would have been asked. `own` are paths in the folders that aren't evidence."""
    unread = Unread(strict=True) if unread is None else unread
    found, seen, heads = {kind: [] for kind in KINDS}, set(), {}
    for path, explicit in _files(paths, unread, own):
        real = os.path.realpath(path)
        if real in seen:
            continue
        seen.add(real)
        kind, head, problem = None, b"", _not_a_file(path)
        if not problem:
            kind, head, problem = _looked_at(path)
        if kind == "zeek_other":            # http.log, ssl.log, ...: nothing the map uses
            log.info("skipping %s: %s", shown(path), UNUSED)
        elif problem:
            being_written = kind == "nfcapd" and not explicit and "current" in os.path.basename(path)
            unread.whole(path, problem, ask=not being_written and (
                explicit or bool(kind) or problem != UNKNOWN or bool(_LIKELY.search(os.path.basename(path)))))
        else:
            _once(path, found[kind], heads.setdefault((kind, head), []), unread)
    if not found["pcap"] and not found["nfcapd"] and not found["zeek"]:
        raise SourceError("no pcap, pcapng, nfcapd or Zeek conn log files found in: " + ", ".join(map(str, paths))
                          + (f"\nNot read:\n{named(unread.items)}" if unread.items else ""))
    if found["zeek"] and (found["pcap"] or found["nfcapd"]):
        log.warning("both Zeek conn logs and captures or NetFlow: a connection recorded in both is counted twice")
    return found


def _once(path, found, alike, unread):
    """Add a file to `found`, unless it holds the same as one of `alike` (files that begin the
    same); of a file and a copy of its first part, the longer is kept."""
    for i, other in enumerate(alike):
        try:
            shorter = files.contained(other, path)
        except OSError:                                # said when it is read
            shorter = None
        if shorter is not None:
            longer = other if shorter == path else path
            unread.whole(shorter, f"a copy of {longer}, which is read", ask=False)
            found[found.index(other)] = alike[i] = longer
            return
    alike.append(path)
    found.append(path)


def manifest(found):
    """[(absolute path, size, mtime_ns)] for the files in `found`: what a case was built from."""
    out = []
    for path in (path for kind in ("pcap", "nfcapd", "dhcp", "events", "zeek", "zeek_dns") for path in found.get(kind, [])):
        st = os.stat(path)
        out.append((os.path.abspath(path), st.st_size, st.st_mtime_ns))
    return out


def read(found, dns=None, workers=1, stage=None, dhcp_observations=None, dhcp_tz=None, logon_claims=None, unread=None,
         clocks_found=None):
    """Flows from the files in `found`, sorted by start time.

    If `dns` is a dict, it is filled with the DNS answers seen in the pcaps and Zeek's dns
    logs: {name: {ip: [first seen, last seen]}}. NetFlow carries no DNS content. If
    `dhcp_observations` is a list, it gets what the DHCP logs and the DHCP messages in the
    pcaps tell (dhcp.py), Windows logs read in zone `dhcp_tz`. If `logon_claims` is a list, it
    gets the claims the Windows Security events make (logons.py).
    workers: how many files to read at once, in worker processes. `stage` (see progress.py)
    is told the bytes read. `unread` gets what isn't read (unread.py); without it, a file
    that can't be read is an error (SourceError).

    Where the sources' clocks differ, the times of all of this are corrected (clocks.py). If
    `clocks_found` is a list, it gets a clocks.Clock for each source."""
    stage = stage or (lambda amount=0, note=None: None)
    unread = Unread(strict=True) if unread is None else unread
    unread.reading = True

    def one_by_one(kind, what, reader, out, *args):
        """Read the files of a kind; `out.extend` takes what each gives, if anything does."""
        for path in found.get(kind, []) if out is not None else []:
            left = {}
            result = attempt(reader, path, *args, left)
            if isinstance(result, Failed):
                unread.failed(path, result)
            else:
                out.extend(result)
                unread.parts(path, left)
            stage(size_of(path), f"{what} {shown(os.path.basename(path))}")

    def captures(unread, shifts=None):
        """(flows, DNS answers, DHCP observations, what was seen in each) of the captures."""
        names, leases, seen = None if dns is None else {}, None if dhcp_observations is None else [], {}
        return read_pcaps(found["pcap"], names, workers, stage, leases, unread, shifts, seen), names, leases, seen

    flows, names, leases, seen = captures(unread) if found["pcap"] else ([], None, None, {})
    exporters = netflow.exporters(netflow.records_of(found["nfcapd"], workers, stage, unread) if found["nfcapd"] else [])
    logs = {}
    logged = zeek.read_conn(found["zeek"], workers, stage, in_order, unread, logs) if found.get("zeek") else []
    shifts = _shifts(seen, exporters, logs, [] if clocks_found is None else clocks_found)
    again = {path: shift for path in seen if (shift := shifts.get(("pcap", path)))}
    if again:
        # Packets are merged in time order: they are read once more, now by the corrected times.
        stage(-sum(size_of(path) for path in found["pcap"]), "again, with the clocks corrected")
        flows, names, leases, _ = captures(Unread(quiet=True), again)
    merge_dns(dns, names or {})
    flows.extend(netflow.pair_records(_corrected(r, shifts.get(("netflow", name)), r._replace)
                                      for name, records in exporters.items() for r in records))

    def of_zeek(path):
        return shifts.get(("zeek", clocks.zeek_sensor(path)))
    logged = [_corrected(f, of_zeek(f.source), partial(replace, f)) for f in logged]
    flows.extend(zeek.once(logged, lambda f: clocks.zeek_sensor(f.source)) if len(set(map(clocks.zeek_sensor, logs))) > 1 else logged)
    one_by_one("dhcp", "DHCP log", lambda path, tz, left: dhcp.read_file(path, tz, left, of_zeek(path)), dhcp_observations,
               dhcp_tz or dhcp.timezone_named("UTC"))
    if leases:
        dhcp_observations.extend(leases)
    one_by_one("events", "events", logons.read_file, logon_claims)
    one_by_one("zeek_dns", "Zeek DNS log", lambda path, left: zeek.dns_answers(path, dns, left, of_zeek(path)),
               None if dns is None else [])
    flows.sort(key=lambda f: (f.start, f.src, f.dst, f.sport, f.dport))
    return flows


def _corrected(record, shift, changed):
    """A flow or NetFlow record with its times corrected; `changed` makes the new one."""
    return changed(start=shift.corrected(record.start), end=shift.corrected(record.end)) if shift else record


def _shifts(seen, exporters, logs, clocks_found):
    """What corrects the clocks of the sources (clocks.py): {("pcap", path), ("netflow", exporter's
    name) or ("zeek", clocks.zeek_sensor()): clocks.Shift}. seen: {capture: (first time, last time,
    Starts)}; exporters: {name: records}; logs: {conn log: Starts}. `clocks_found` gets a Clock for
    each source."""
    sources, by_sensor = [], {}                      # sources: ([its keys], clocks.Source)
    for paths in clocks.rotated([(path, first, last) for path, (first, last, _) in seen.items()]):
        sources.append(([("pcap", p) for p in paths],
                        clocks.Source(os.path.abspath(paths[0]), len(paths), _all(seen[p][2] for p in paths))))
    for name, records in exporters.items():
        sources.append(([("netflow", name)], clocks.Source(name, len({r.source for r in records}), netflow.starts(records))))
    for path in logs:
        by_sensor.setdefault(clocks.zeek_sensor(path), []).append(path)
    for sensor, paths in by_sensor.items():
        sources.append(([("zeek", sensor)], clocks.Source(os.path.abspath(paths[0]), len(paths), _all(logs[p] for p in paths))))
    out = {}
    for (keys, _), (clock, shift) in zip(sources, clocks.measure([source for _, source in sources])):
        clocks_found.append(clock)
        if shift:
            log.warning("%s: its clock is %s; corrected", shown(clock.name), clocks.behind(clock))
            out.update(dict.fromkeys(keys, shift))
    return out


def _all(found):
    """Several clocks.Starts as one."""
    out = clocks.Starts()
    for starts in found:
        out.update(starts)
    return out
