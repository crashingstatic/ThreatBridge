"""DNS messages: the names a response answers for, and the aliases and addresses it gives them.

Each record is read by itself, so one of a type nobody knows, or a message cut short, costs only
what it holds."""
import socket
import struct

_A, _CNAME, _AAAA, _INTERNET = 1, 5, 28, 1
_RECORD = struct.Struct(">HHIH")       # type, class, time to live, length of what follows

MOST_NAMES = 100      # a response's; resolvers give up on far shorter chains of aliases
MOST_PAIRS = 10_000   # its names times its addresses, as every name has every address


def too_many(names, ips):
    """Whether a response is one made to waste time and memory."""
    return len(names) > MOST_NAMES or len(names) * len(ips) > MOST_PAIRS


def _name(data, at):
    """(the name at `at`, in lower case and without its last dot; where what follows it begins)."""
    labels, after, earliest, size = [], None, at, 0
    while data[at]:
        n = data[at]
        if n >= 0xc0:                              # the rest is somewhere before
            target = (n & 0x3f) << 8 | data[at + 1]
            after = after or at + 2
            if target >= earliest:                 # or it could go round for ever
                raise ValueError("a name that points forward")
            at = earliest = target
            continue
        if n > 63 or at + n >= len(data):
            raise ValueError("a name cut short")
        # A dot inside a label isn't one between two.
        labels.append(data[at + 1:at + 1 + n].decode("ascii", "replace").replace(".", "\\."))
        at += n + 1
        size += n + 1
        if size > 254:                             # with its end, 255 (RFC 1035, 3.1)
            raise ValueError("a name too long")
    return ".".join(labels).lower(), after or at + 1


def answers(data):
    """What a response says: (names asked about, [(name, "alias" or "address", its value)], whether
    all of it could be read). None if it isn't a response, or gives an error."""
    if len(data) < 12:
        return None
    flags, asked, answered = struct.unpack_from(">HHH", data, 2)
    if not flags & 0x8000 or flags & 0xf:
        return None
    names, records, whole, at = set(), [], True, 12
    try:
        for _ in range(asked):
            name, at = _name(data, at)
            names.add(name)
            at += 4
        for _ in range(answered):
            owner, at = _name(data, at)
            kind, cls, _, size = _RECORD.unpack_from(data, at)
            at += _RECORD.size
            value = data[at:at + size]
            if len(value) < size:
                raise ValueError("a record cut short")
            if cls == _INTERNET and kind == _CNAME:
                try:
                    records.append((owner, "alias", _name(data, at)[0]))
                except (IndexError, ValueError):
                    whole = False
            elif cls == _INTERNET and (kind, size) in ((_A, 4), (_AAAA, 16)):
                family = socket.AF_INET if kind == _A else socket.AF_INET6
                records.append((owner, "address", socket.inet_ntop(family, value)))
            at += size
    except (IndexError, ValueError, struct.error):
        return names, records, False
    return names, records, whole
