"""Reading the evidence files found: flows, and what the logs tell besides, by clocks that agree."""
import logging
import os
from dataclasses import replace
from functools import partial

from . import clocks, dhcp, logons, netflow, zeek
from .pcap import merge_dns, read_pcaps
from .unread import Failed, Unread, attempt, size_of
from .values import shown
from .workers import in_order

log = logging.getLogger(__name__)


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
    captures = partial(_captures, found["pcap"], dns is not None, dhcp_observations is not None, workers, stage)
    flows, names, leases, seen = captures(unread)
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
    flows.sort(key=lambda f: (f.start, f.src, f.dst, f.sport, f.dport))

    each = partial(_one_by_one, found, stage, unread)
    if dhcp_observations is not None:
        zone = dhcp_tz or dhcp.timezone_named("UTC")
        for told in each("dhcp", "DHCP log", lambda path, left: dhcp.read_file(path, zone, left, of_zeek(path))):
            dhcp_observations.extend(told)
        dhcp_observations.extend(leases or [])
    if logon_claims is not None:
        for told in each("events", "events", logons.read_file):
            logon_claims.extend(told)
    if dns is not None:
        for _ in each("zeek_dns", "Zeek DNS log", lambda path, left: zeek.dns_answers(path, dns, left, of_zeek(path))):
            pass                                    # it filled `dns`
    return flows


def _captures(paths, with_names, with_leases, workers, stage, unread, shifts=None):
    """(flows, DNS answers, DHCP observations, what was seen in each) of the captures."""
    if not paths:
        return [], None, None, {}
    names, leases, seen = {} if with_names else None, [] if with_leases else None, {}
    return read_pcaps(paths, names, workers, stage, leases, unread, shifts, seen), names, leases, seen


def _one_by_one(found, stage, unread, kind, what, reader):
    """What `reader`(path, left) gives for each file of a kind; `left`: what it leaves out (unread.py)."""
    for path in found.get(kind, []):
        left = {}
        result = attempt(reader, path, left)
        if isinstance(result, Failed):
            unread.failed(path, result)
        else:
            yield result
            unread.parts(path, left)
        stage(size_of(path), f"{what} {shown(os.path.basename(path))}")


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
