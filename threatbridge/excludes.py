"""Shared, file-backed exclude list: IPs, CIDRs and domain names.

The file holds {"entries": [...]}, each {"entry", "by", "at"} (who added it and when, D56), or just the entry."""
import logging

from .history import now, signed
from .jsonstore import JsonStore
from .query import ValidationError, parse_exclude

log = logging.getLogger(__name__)
MAX_EXCLUDES = 5000


class ExcludeStore:
    def __init__(self, path):
        self.store = JsonStore(path, "entries")
        self.history = None             # where changes are logged (history.History), if anywhere

    def _canonical(self, item):
        """The entry as parse_exclude() writes it, or None (with a warning) if the file holds
        something invalid, e.g. after a hand edit: one bad line must not break every query."""
        try:
            return parse_exclude(item.get("entry") if isinstance(item, dict) else item)
        except ValidationError:
            log.warning("%s: ignoring invalid entry %r", self.store.path, item)
            return None

    def _valid(self, items):
        found = {}
        for item in items:
            entry = self._canonical(item)
            if entry:
                found.setdefault(entry, signed(item))
        return found

    def view(self):
        """{entry: {"by", "at"}}, in the order they were added."""
        return self._valid(self.store.read_all()["entries"])

    def list(self):
        return list(self.view())

    def _log(self, *change):
        if self.history:
            self.history.add(*change)

    def add(self, value, by=None):
        entry = parse_exclude(value)
        with self.store.locked([lambda: self._log(by, "exclude", entry)]) as items:
            known = self._valid(items)
            if entry not in known:
                if len(known) >= MAX_EXCLUDES:
                    raise ValidationError(f"the exclude list has {MAX_EXCLUDES:,} entries, the most it can hold: remove some first")
                items.append({"entry": entry, "by": by, "at": now()})
            return list(self._valid(items))

    def remove(self, value, by=None):
        entry = parse_exclude(value)
        was = []
        with self.store.locked([lambda: self._log(by, "unexclude", entry, was)]) as items:
            was += [i for i in items if self._canonical(i) == entry]
            items[:] = [i for i in items if self._canonical(i) != entry]
            return list(self._valid(items))
