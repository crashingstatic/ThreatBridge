"""Who changed what the analysts share: a log beside the marks, one JSON object a line, only ever added to (D56).

{"at": time, "by": the name in the analyst's certificate or null (local mode), "did": one of DID, "what": text,
"was": what was taken away or replaced, if anything}. `was` is for whoever has to put it back; the API gives the rest.
Of a saved map it has the name, the time and who saved it, not the map."""
import fcntl
import json
import logging
import os
from datetime import datetime, timezone

from .query import ValidationError, fmt_time, parse_time
from .sources.values import shown

log = logging.getLogger("threatbridge")
FILE = "changes.jsonl"
MAX_CHANGES = 200           # listed at once
DID = {"mark": "marked compromised", "unmark": "unmarked", "share": "replaced the shared marks", "exclude": "excluded",
       "unexclude": "took off the exclude list", "save": "saved the map", "delete": "deleted the saved map",
       "pcap": "fetched the packets of"}


def now():
    return fmt_time(datetime.now(timezone.utc))


def analyst(environ):
    """The name in the certificate a request came with, or None if it came with none (local mode)."""
    ask = getattr(environ.get("gunicorn.socket"), "getpeercert", None)
    cert = ask() if ask else None
    if not cert:
        return None
    subject = {key: value for part in cert.get("subject", ()) for key, value in part}
    return shown(subject.get("commonName") or f"certificate {cert.get('serialNumber', 'without a name')}")


def signed(entry):
    """Who made an entry of a shared list, and when, as its file has it: null where it doesn't say, or can't be read."""
    by, at = (entry.get(k) if isinstance(entry, dict) else None for k in ("by", "at"))
    try:
        at = fmt_time(parse_time(at)) if isinstance(at, str) else None
    except ValidationError:
        at = None
    return {"by": shown(by) if isinstance(by, str) and by else None, "at": at}


class History:
    def __init__(self, path):
        self.path = path

    def add(self, by, did, what, was=None):
        """Log one change that was made. If it can't be written, the change stands: the server's own log says so."""
        log.info("%s: %s %s", by or "local", DID[did], what)
        line = json.dumps({"at": now(), "by": by, "did": did, "what": what, **({"was": was} if was else {})})
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            with open(self.path, "ab+", opener=lambda path, flags: os.open(path, flags, 0o600)) as fh:     # as the lists are
                fcntl.flock(fh, fcntl.LOCK_EX)           # whole lines, whichever worker writes
                end = fh.seek(0, os.SEEK_END)
                fh.seek(max(0, end - 1))
                broken = end and fh.read(1) != b"\n"     # a line cut short by a full disk doesn't take this one with it
                fh.write((b"\n" if broken else b"") + line.encode() + b"\n")
        except OSError as e:
            log.error("%s: this change is not in it: %s", self.path, e)

    def _lines(self):
        try:
            with open(self.path, "rb") as fh:
                return [line for line in fh.read().split(b"\n") if line.strip()]
        except FileNotFoundError:
            return []

    def count(self):
        return len(self._lines())

    def last(self, limit):
        """The latest changes, newest first, and how many there are. A line that can't be read is left out."""
        lines, found = self._lines(), []
        for line in reversed(lines):
            if len(found) == limit:
                break
            try:
                entry = json.loads(line)
                change = {**signed(entry), "did": entry["did"], "what": entry["what"]}
                readable = change["at"] and change["did"] in DID and isinstance(change["what"], str)
            except (ValueError, KeyError, TypeError, RecursionError):
                readable = False
            if readable:
                found.append(change)
            else:
                log.warning("%s: ignoring a line that can't be read", self.path)
        return found, len(lines)


def beside(marks_file):
    """The log's place: beside the marks."""
    return os.path.join(os.path.dirname(os.path.abspath(marks_file)), FILE)
