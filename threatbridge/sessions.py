"""Saved maps (analysis sessions), shared by every analyst: one JSON file each in a directory.

A map is a document the UI writes and reads back (hosts, positions, connections, highlights,
toolbar); the server keeps it as it is, within a size limit, under a name: {"name", "by", "map"}, with
who saved it (D56).
"""
import base64
import hashlib
import json
import os
from datetime import datetime, timezone

from .history import signed
from .jsonstore import StoreError, cant_write, locked, write_atomically
from .query import ValidationError, fmt_time

MAX_NAME = 100
MAX_BYTES = 2 * 2**20
MAX_SESSIONS = 500
MAX_DEPTH = 50              # objects and lists within each other; the page's have 4
LONGEST = 200               # characters of a file's name made from the map's
HEAD = 8192                 # bytes of a file that hold all but the map


class NotFound(Exception):
    pass


class Conflict(Exception):
    """A map is saved under that name, or another than the one to be replaced or deleted. `there` is it."""
    def __init__(self, message, there):
        super().__init__(message)
        self.there = there


def parse_name(value):
    name = value.strip() if isinstance(value, str) else ""
    if not name or len(name) > MAX_NAME or not name.isprintable():
        raise ValidationError(f"a map's name is 1 to {MAX_NAME} printable characters")
    return name


def _too_deep(doc):
    level, depth = [doc], 0
    while level:
        depth += 1
        if depth > MAX_DEPTH:
            return True
        level = [x for v in level for x in (v.values() if isinstance(v, dict) else v) if isinstance(x, (dict, list))]
    return False


class SessionStore:
    def __init__(self, directory):
        self.directory = directory
        self.history = None             # where changes are logged (history.History), if anywhere

    def _file(self, name):
        """A name that would make too long a file name (file systems take 255 bytes) is kept in the file only."""
        encoded = name.encode()
        stem = base64.urlsafe_b64encode(encoded).decode().rstrip("=")
        return (stem if len(stem) <= LONGEST else "~" + hashlib.sha256(encoded).hexdigest()) + ".json"

    def _head(self, path):
        """All but the map of a saved map's file, without reading the map if the server wrote it."""
        with open(path, "rb") as fh:
            head, map_follows, _ = fh.read(HEAD).partition(b',"map":')
            try:
                doc = json.loads(head + b"}") if map_follows else json.loads(head + fh.read())
            except (ValueError, RecursionError):
                return {}
        return doc if isinstance(doc, dict) else {}

    def _name(self, filename):
        """The name a file in the directory was saved under, or None if it isn't a saved map."""
        if not filename.endswith(".json"):
            return None
        stem = filename[:-len(".json")]
        try:
            if stem.startswith("~"):
                name = self._head(os.path.join(self.directory, filename)).get("name")
            else:
                name = base64.urlsafe_b64decode(stem + "=" * (-len(stem) % 4)).decode()
            return name if isinstance(name, str) and self._file(name) == filename else None
        except (ValueError, FileNotFoundError):
            return None

    def _saved(self, path):
        """{"saved": when, "by": who}."""
        return {"saved": fmt_time(datetime.fromtimestamp(os.stat(path).st_mtime, timezone.utc)), "by": signed(self._head(path))["by"]}

    def list(self):
        """[{"name", "saved", "by"}], the most recently saved first."""
        try:
            files = os.listdir(self.directory)
        except FileNotFoundError:
            return []
        out = []
        for f in files:
            name = self._name(f)
            if name is not None:
                try:
                    out.append({"name": name, **self._saved(os.path.join(self.directory, f))})
                except FileNotFoundError:   # deleted meanwhile
                    pass
        return sorted(out, key=lambda s: (s["saved"], s["name"]), reverse=True)

    def get(self, name):
        name = parse_name(name)
        path = os.path.join(self.directory, self._file(name))
        try:
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
            saved = self._saved(path)
        except FileNotFoundError:
            raise NotFound(f"no saved map called {name!r}")
        except (ValueError, RecursionError) as e:
            raise StoreError(f"{path} is not valid JSON ({e}); fix or remove it")
        if not isinstance(doc, dict) or not isinstance(doc.get("map"), dict):
            raise StoreError(f"{path} is not a saved map; fix or remove it")
        return {"name": name, **saved, "map": doc["map"]}

    def _same(self, name, path, seen):
        """The map at `path` as list() gives it, or None. Conflict unless `seen` is when it was saved."""
        try:
            there = {"name": name, **self._saved(path)}
        except FileNotFoundError:
            return None
        if there["saved"] != seen:
            raise Conflict(f"a map called {name!r} is already saved" if seen is None else
                           f"the map {name!r} has been saved again since", there)
        return there

    def save(self, name, doc, replaces=None, by=None):
        """Save the map `doc`. If one is saved under the name, `replaces` must be when it was saved."""
        name = parse_name(name)
        if not isinstance(doc, dict):
            raise ValidationError("the map must be a JSON object")
        if _too_deep(doc):
            raise ValidationError(f"the map is nested more than {MAX_DEPTH} deep")
        if replaces is not None and not isinstance(replaces, str):
            raise ValidationError("replaces is when the map to replace was saved, as the list of saved maps has it")
        path = os.path.join(self.directory, self._file(name))
        text = json.dumps({"name": name, "by": by, "map": doc}, separators=(",", ":"))
        if len(text.encode()) > MAX_BYTES:
            raise ValidationError(f"the map is larger than {MAX_BYTES // 2**20} MB")
        with locked(os.path.join(self.directory, ".lock")):
            was = self._same(name, path, replaces)
            if was is None and len(self.list()) >= MAX_SESSIONS:
                raise ValidationError(f"{MAX_SESSIONS} maps are saved already; delete some first")
            write_atomically(path, text)
            if self.history:
                self.history.add(by, "save", name, was)
            return {"name": name, **self._saved(path)}

    def delete(self, name, saved=None, by=None):
        """Delete a map; if `saved` is given, only the one saved then."""
        name = parse_name(name)
        path = os.path.join(self.directory, self._file(name))
        with locked(os.path.join(self.directory, ".lock")):
            try:
                was = self._same(name, path, saved) if saved is not None else {"name": name, **self._saved(path)}
                if was is None:
                    raise FileNotFoundError
            except FileNotFoundError:
                raise NotFound(f"no saved map called {name!r}")
            with cant_write(path):
                os.remove(path)
            if self.history:
                self.history.add(by, "delete", name, was)
