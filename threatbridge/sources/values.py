"""Values in logs, checked: a log can hold anything (None: not such a value)."""
import ipaddress
import math
from datetime import datetime

LAST_TIME = 253402300800.0       # the year 10000: later than any date Python can show
_MILLISECONDS = 1e11             # an epoch time from here on is in milliseconds (1973 on)
_LARGEST = 2 ** 63               # the case database's integers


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
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None
