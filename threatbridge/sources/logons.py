"""Which account made a connection, from Windows Security events (D28).

Read from .evtx files (with the evtx library) or JSON lines of the same records, as evtx_dump
writes them ({"Event": {"System": ..., "EventData": ...}}). Four events:

- 4624, an account logged on: on the host logged on to (Computer), from IpAddress. Network
  logons only (types 3, 8 and 10).
- 4648, a logon with explicit credentials, on the host where they were used (Computer): from there
  to TargetServerName, if it names another host; and from IpAddress to there, as Microsoft
  describes the field. With a service's port, not a client's, IpAddress is the server's instead,
  as Windows writes it for file shares.
- 4768, a Kerberos ticket-granting ticket: on the domain controller (Computer), for the client
  at IpAddress.
- 4769, a Kerberos service ticket: on the domain controller, for the client at IpAddress, to
  ServiceName; also the client's connection to that service's host.

Machine accounts (ending in "$") and ANONYMOUS LOGON are left out. Each event makes claims (Claim).
Names are resolved at the claim's time (Names). An event that tells the client's port labels the
connection from that port that was open then, or none. Any other labels the one flow between its
ends within the tolerance that fits best: a preferred port first, then the nearest in time. One
user that Windows spells in several ways gets one name (one_name). Labels only: nothing is scored
or ranked.
"""
import ipaddress
import json
import os
import re
import struct
from collections import namedtuple

from .files import File, lines, text as as_text
from .unread import Unreadable
from .values import epoch, from_json, port

MAGIC = b"ElfFile\0"
NETWORK_LOGONS = {3: {445, 139, 135, 5985, 5986, 389, 636, 3268, 1433}, 8: {80, 443}, 10: {3389}}
EXPLICIT_PORTS = {445, 135, 3389, 5985, 5986}
KERBEROS = {88}
SERVICE_PORTS = {"cifs": {445, 139}, "host": {445, 135, 139}, "http": {80, 443}, "mssqlsvc": {1433},
                 "termsrv": {3389}, "ldap": {389, 636, 3268}, "wsman": {5985, 5986}, "rpcss": {135}}
SERVICES = set().union(EXPLICIT_PORTS, KERBEROS, *NETWORK_LOGONS.values(), *SERVICE_PORTS.values())
_DOMAIN_SID = re.compile(r"(S-1-5-21-\d+-\d+-\d+)-\d+")

# What an event says of a connection: `src` and `dst` are addresses or ("name", host name);
# `ports` the destination ports it would rather have; `client_port` the source port, if it tells
# it; `domain_sid` the SID of the account's domain, or None.
Claim = namedtuple("Claim", "src dst time account event logon_type ports source client_port domain_sid",
                   defaults=(None, None))


def kind(head):
    """"evtx" or "jsonl" for the first bytes of a Security event log, else None."""
    if head.startswith(MAGIC):
        return "evtx"
    text = as_text(head).lstrip()
    if text.startswith("{") and '"Event"' in text[:2000] and '"System"' in text[:4000]:
        return "jsonl"
    return None


def _value(v):
    """A field's value: evtx gives some as {"#text": ..., "#attributes": ...}."""
    if isinstance(v, dict):
        return v.get("#text")
    return v


def _address(v):
    """An address from an event's IpAddress, without its IPv4-mapped prefix; None for none or
    the host itself."""
    v = (str(_value(v) or "")).strip()
    if v.startswith("::ffff:"):
        v = v[7:]
    try:
        addr = ipaddress.ip_address(v)
    except ValueError:
        return None
    return None if addr.is_loopback or addr.is_unspecified else str(addr)


def _account(data, user="TargetUserName", domain="TargetDomainName"):
    name = str(_value(data.get(user)) or "").strip()
    if not name or name == "-" or name.split("@")[0].endswith("$") or name.upper() == "ANONYMOUS LOGON":
        return None
    dom = str(_value(data.get(domain)) or "").strip()
    return f"{dom}\\{name}" if dom and dom != "-" and "@" not in name else name


def _client_port(data):
    """The source port of the client's connection; None if the event doesn't tell."""
    return port(_value(data.get("IpPort"))) or None


def _domain_sid(data, field="TargetUserSid"):
    found = _DOMAIN_SID.fullmatch(str(_value(data.get(field)) or "").strip())
    return found[1] if found else None


def _time(system):
    created = system.get("TimeCreated")
    attrs = created.get("#attributes", created) if isinstance(created, dict) else None
    return epoch(attrs.get("SystemTime")) if isinstance(attrs, dict) else None


def _whole(value):
    """An event's whole number, or None."""
    try:
        return int(_value(value))
    except (TypeError, ValueError, OverflowError):
        return None


INCOMPLETE = "logon event(s) without a time or a host name"


def claims_of(record, source="", left=None):
    """The claims (Claim) one event record ({"Event": {...}}) makes. One of the four events that lacks
    its time or host is counted in `left` ({reason: count})."""
    event = record.get("Event", record)
    system = event.get("System") if isinstance(event, dict) else None
    if not isinstance(system, dict):
        return []
    number = _whole(system.get("EventID"))
    if number not in _CLAIMS:
        return []
    data, t = event.get("EventData"), _time(system)
    computer = str(_value(system.get("Computer")) or "").strip()
    if t is None or not computer or not isinstance(data, dict):
        if left is not None:
            left[INCOMPLETE] = left.get(INCOMPLETE, 0) + 1
        return []
    return _CLAIMS[number](data, ("name", computer), t, number, source)


def _network_logon(data, here, t, number, source):
    logon_type = _whole(data.get("LogonType"))
    src, account = _address(data.get("IpAddress")), _account(data)
    if logon_type not in NETWORK_LOGONS or not src or not account:
        return []
    return [Claim(src, here, t, account, number, logon_type, NETWORK_LOGONS[logon_type], source, _client_port(data), _domain_sid(data))]


def _explicit_credentials(data, here, t, number, source):
    account, address, its_port = _account(data), _address(data.get("IpAddress")), _client_port(data)
    server = str(_value(data.get("TargetServerName")) or "").strip()
    if not account:
        return []
    if address and its_port in SERVICES:
        return [Claim(here, address, t, account, number, None, {its_port}, source)]
    out = []
    if server and server.lower() not in ("-", "localhost"):
        out.append(Claim(here, ("name", server), t, account, number, None, EXPLICIT_PORTS, source))
    if address:
        out.append(Claim(address, here, t, account, number, None, EXPLICIT_PORTS, source, its_port))
    return out


def _ticket(data, here, t, number, source):
    client, account = _address(data.get("IpAddress")), _account(data)
    if not client or not account:
        return []
    sid = _domain_sid(data, "TargetSid")           # only a 4768 has it
    return [Claim(client, here, t, account, number, None, KERBEROS, source, _client_port(data), sid)]


def _service_ticket(data, here, t, number, source):
    """The client asked here for a ticket; it is for a service it is about to use."""
    out = _ticket(data, here, t, number, source)
    service = str(_value(data.get("ServiceName")) or "").strip()
    cls, _, host = service.rpartition("/") if "/" in service else ("", "", service)
    host = host.split(":")[0].rstrip("$")
    if out and host and host.lower() != "krbtgt":
        out.append(Claim(out[0].src, ("name", host), t, out[0].account, number, None,
                         SERVICE_PORTS.get(cls.split("/")[0].lower(), set()), source))
    return out


_CLAIMS = {4624: _network_logon, 4648: _explicit_credentials, 4768: _ticket, 4769: _service_ticket}


UNREADABLE = "event(s) that can't be read"


def records(path, left):
    """The event records of a .evtx file or a JSON-lines file, as dicts. What can't be read is counted
    in `left` ({reason: count or None})."""
    with File(path) as f:
        head = f.read(4096)
        compressed = f.compressed
    found = kind(head)
    if found == "evtx":
        yield from _evtx(path, head, compressed, left)
    elif found == "jsonl":
        for line in lines(path, left):
            line = line.strip()
            if not line:
                continue
            try:
                rec = from_json(line)
            except (ValueError, RecursionError):
                rec = None
            if isinstance(rec, dict):
                yield rec
            else:
                left[UNREADABLE] = left.get(UNREADABLE, 0) + 1
    else:
        raise Unreadable("not a Windows event log ThreatBridge reads")


def _evtx(path, head, compressed, left):
    if compressed:
        raise Unreadable("a compressed .evtx file: unpack it first")
    try:
        from evtx import PyEvtxParser
    except ImportError:                          # pragma: no cover (a dependency)
        raise Unreadable("reading .evtx needs the evtx package")
    if len(head) >= 44 and os.path.getsize(path) < 4096 + 65536 * struct.unpack_from("<H", head, 42)[0]:
        left["the file is cut off"] = None           # the library doesn't say so
    try:
        found = PyEvtxParser(str(path)).records_json()
    except (RuntimeError, OSError) as e:
        raise Unreadable(f"not a readable .evtx file ({e})")
    while True:
        try:
            rec = json.loads(next(found)["data"])
        except StopIteration:
            return
        except (RuntimeError, ValueError, KeyError, TypeError, RecursionError):
            left[UNREADABLE] = left.get(UNREADABLE, 0) + 1
            continue
        if isinstance(rec, dict):
            yield rec


def read_file(path, left):
    """Every claim the events of one file make. What is left out is told in `left` ({reason: count or
    None})."""
    out, n = [], 0
    for rec in records(path, left):
        n += 1
        out.extend(claims_of(rec, path, left))
    if not n and not _empty(path):
        raise Unreadable("no event in it can be read")
    return out


def _empty(path):
    """Whether a .evtx file says that it holds no events, as after its log was cleared."""
    with open(path, "rb") as fh:
        head = fh.read(32)
    return head.startswith(MAGIC) and len(head) == 32 and struct.unpack_from("<Q", head, 24)[0] == 1


def _short(name):
    return name.strip().lower().rstrip(".").rstrip("$").split(".")[0]


class Names:
    """Host names to addresses at a time: from a hosts file ({name: [ip]}), the analyst's own word;
    then DHCP holdings (dhcp.holdings) and the capture's DNS answers ({name: {ip: [first, last]}}).
    A full name matches the same full name; any name also matches by its first label, but in the
    hosts file not another full name."""

    def __init__(self, holdings=(), dns=None, hosts=None):
        self.leases, self.dns, self.hosts, self.first_labels = {}, {}, {}, {}
        for ip, _mac, name, start, until, _src in holdings:
            if name:
                self.leases.setdefault(_short(name), []).append((start, until, ip))
        for name, seen in (dns or {}).items():
            for ip, (first, last) in seen.items():
                self.dns.setdefault(name.lower().rstrip("."), []).append((first, last, ip))
                self.dns.setdefault(_short(name), []).append((first, last, ip))
        for name, ips in (hosts or {}).items():
            name = name.lower().rstrip(".")
            self.hosts.setdefault(name, set()).update(ips)
            if "." in name:
                self.first_labels.setdefault(_short(name), set()).update(ips)

    def resolve(self, name, t):
        """The address `name` had at time t, or None when nothing says or the sources disagree."""
        full, short = name.strip().lower().rstrip(".").rstrip("$"), _short(name)
        known = self.hosts.get(full) or self.hosts.get(short) or (self.first_labels.get(short) if full == short else None)
        if known and len(known) == 1:
            return next(iter(known))
        held = {ip for start, until, ip in self.leases.get(short, []) if start <= t and (until is None or t <= until)}
        if len(held) == 1:
            return held.pop()
        if held:
            return None
        for key in (full, short):
            seen = self.dns.get(key, [])
            if seen:
                ips = {ip for _, _, ip in seen}
                if len(ips) == 1:
                    return ips.pop()
                nearest = min(seen, key=lambda s: 0 if s[0] <= t <= s[1] else min(abs(t - s[0]), abs(t - s[1])))
                return nearest[2]
        return None


def read_hosts(path):
    """A hosts file ("address name [alias ...]", # comments) as {name: [address]}."""
    out = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.split("#", 1)[0].split()
            if len(parts) >= 2:
                try:
                    ip = str(ipaddress.ip_address(parts[0]))
                except ValueError:
                    continue
                for name in parts[1:]:
                    out.setdefault(name.lower(), []).append(ip)
    return out


def _parts(account):
    """(domain, user) of an account as an event spells it, in lower case: DOMAIN\\user or user@domain."""
    account = account.lower()
    if "\\" in account:
        return tuple(account.split("\\", 1))
    user, _, domain = account.partition("@")
    return domain, user


def _short_domains(claims):
    """{a domain's DNS name: its short name}, for the DNS names that belong to a short name in
    `claims`: the one whose accounts have the same domain SID, or, when no SID says, the one that is
    the DNS name's first label."""
    sids = {}
    for c in claims:
        sids.setdefault(_parts(c.account)[0], set()).update({c.domain_sid} - {None})
    short = {d for d in sids if d and "." not in d}
    out = {}
    for domain in sids:
        if "." not in domain:
            continue
        same = [s for s in short if sids[s] & sids[domain]]
        label = domain.split(".")[0]
        if len(same) == 1:
            out[domain] = same[0]
        elif not same and label in short and not (sids[label] and sids[domain]):
            out[domain] = label
    return out


def one_name(claims):
    """{an account as spelled: the spelling to show}. Windows writes one user as CORP\\alice,
    alice@CORP.EXAMPLE and corp.example\\Alice; the spelling with the short domain name is shown, or
    else the first."""
    short, shown = _short_domains(claims), {}
    spelled = list(dict.fromkeys(c.account for c in sorted(claims, key=lambda c: c.time)))
    for account in sorted(spelled, key=lambda a: "." in _parts(a)[0]):       # stable: the first of each
        domain, user = _parts(account)
        shown.setdefault((short.get(domain, domain), user), account)
    return {a: shown[short.get(_parts(a)[0], _parts(a)[0]), _parts(a)[1]] for a in spelled}


def match(claims, names, flows_between, flows_from_port, tolerance):
    """Labels: [(src, dst, start, sport, dport, proto, account, event, logon type, time, host,
    source)], one per claim that finds its flow; claims that put the same account on the same
    flow by the same event (Windows often logs a logon twice at once) give one label, the
    earliest. `flows_between(src, dst, lo, hi)` gives the flows src -> dst that started in
    [lo, hi] as (start, sport, dport, proto); `flows_from_port(src, dst, sport, lo, hi)` those from
    one port that were open at some time in [lo, hi]."""
    out, shown = {}, one_name(claims)
    for c in sorted(claims, key=lambda c: c.time):
        t, host = c.time, next((end[1] for end in (c.src, c.dst) if isinstance(end, tuple)), "")
        src, dst = (names.resolve(end[1], t) if isinstance(end, tuple) else end for end in (c.src, c.dst))
        if None in (src, dst) or src == dst:
            continue
        if c.client_port:
            found = flows_from_port(src, dst, c.client_port, t - tolerance, t + tolerance)
        else:
            found = flows_between(src, dst, t - tolerance, t + tolerance)
        if not found:
            continue
        best = min(found, key=lambda f: (f[2] not in c.ports, abs(f[0] - t)))
        label = (src, dst, *best[:4], shown[c.account], c.event, c.logon_type)
        out.setdefault(label, label + (t, host, c.source))
    return list(out.values())
