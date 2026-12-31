"""Values in logs, checked: a log can hold anything (None: not such a value)."""
import ipaddress
import json
import math
from datetime import datetime
from functools import lru_cache

LAST_TIME = 253402300800.0       # the year 10000: later than any date Python can show
_MILLISECONDS = 1e11             # an epoch time from here on is in milliseconds (1973 on)
_LARGEST = 2 ** 63               # the case database's integers


def shown(text):
    """Text from the evidence, a file's name included, as it may be shown: what doesn't print (a terminal obeys
    some of it) or turns the text's direction is written out."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in str(text))


@lru_cache(maxsize=4096)
def as_name(path):
    """A file's path as text: a name can hold bytes that are none (from a system that wrote Latin-1), which no
    database or page takes."""
    return str(path).encode("utf-8", "backslashreplace").decode()


def from_json(line):
    """json.loads(line). Half a character ("\\ud800" alone), which no database takes either, is a "?"."""
    record = json.loads(line)
    return json.loads(json.dumps(record, ensure_ascii=False).encode("utf-8", "replace")) if "\\ud" in line.lower() else record


def number(value):
    """A finite number."""
    try:
        value = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return value if math.isfinite(value) else None


def epoch(value):
    """A time as epoch seconds: from epoch seconds or milliseconds (Zeek's JSON::TS_MILLIS), or ISO
    8601."""
    t = number(value)
    if t is None:
        try:
            t = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00")).timestamp()
        except (ValueError, OverflowError, OSError):
            return None
    if t >= _MILLISECONDS:
        t /= 1000
    return t if 0 <= t < LAST_TIME else None


def count(value):
    value = number(value)
    return int(value) if value is not None and 0 <= value < _LARGEST else None


def total(*values):
    """The sum of the counts that are known; None if none is."""
    known = [v for v in map(count, values) if v is not None]
    return count(sum(known)) if known else None


def port(value):
    value = count(value)
    return value if value is not None and value < 65536 else None


def address(value):
    """An IP address, without the zone (fe80::1%eth0) of the machine that wrote it, which can be any text."""
    try:
        return str(ipaddress.ip_address(str(value).strip().partition("%")[0]))
    except ValueError:
        return None
