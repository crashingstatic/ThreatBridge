"""Where the analysts' own work is kept: marks, excludes and saved maps, and the log of their changes
beside the marks (history.py), apart for every case (D54).

Beside a case's database FILE, in the folder `FILE.work`. With a temporary database, in the folder it
would have if it were `threatbridge-<tag>.db` in the work folder (TB_WORK_DIR; the folder the server is
started in), with a tag of the evidence's own: the same evidence finds it again, and no other does. In
Security Onion mode, in the work folder itself. A setting that names one of them goes first."""
import glob
import logging
import os
from collections import Counter
from typing import NamedTuple

from .compromised import CompromisedStore
from .excludes import ExcludeStore
from .history import FILE, History, beside
from .jsonstore import StoreError
from .model import SourceError
from .sessions import SessionStore

log = logging.getLogger(__name__)
WORK = ".work"
_NAMES = {"compromised_file": "compromised.json", "exclude_file": "exclude.json", "sessions_dir": "sessions"}


class Kept(NamedTuple):
    """The paths of one case's marks, excludes and saved maps."""
    compromised_file: str
    exclude_file: str
    sessions_dir: str

    def holds(self):
        """{path: how much it holds}, e.g. "2 marks", of those that hold anything or can't be read."""
        found = {}
        for path, count, what in (
                (self.compromised_file, lambda p: sum(map(len, CompromisedStore(p).store.read_all().values())), "mark"),
                (self.exclude_file, lambda p: len(ExcludeStore(p).store.read_all()["entries"]), "exclude"),
                (self.sessions_dir, lambda p: len(SessionStore(p).list()), "saved map"),
                (beside(self.compromised_file), lambda p: History(p).count(), "logged change")):
            try:
                n = count(path)
            except (StoreError, OSError):
                found[path] = "can't be read"
                continue
            if n:
                found[path] = f"{n} {what}{'s' * (n != 1)}"
        return found


def _in(folder):
    return Kept(*(os.path.join(folder, name) for name in _NAMES.values()))


def _named(cfg):
    """{field: path} of those a setting names."""
    return {field: getattr(cfg, field) for field in _NAMES if getattr(cfg, field)}


def _folder(cfg, tag):
    if cfg.backend == "elastic":
        return cfg.work_dir
    if cfg.backend == "demo":
        return os.path.join(cfg.work_dir, "threatbridge-demo" + WORK)
    return (cfg.case_db or os.path.join(cfg.work_dir, f"threatbridge-{tag()}.db")) + WORK


def places(cfg, tag):
    """Where the work on this case is kept (Kept), saying so and what is there. `tag()` is the
    evidence's own (backends/case_files.py)."""
    folder = _folder(cfg, tag)
    kept = _in(folder)._replace(**_named(cfg))
    holds = kept.holds()
    where = os.path.abspath(folder) if not _named(cfg) else ", ".join(map(os.path.abspath, kept))
    line = f"marks, excludes and saved maps are kept in {where}: {', '.join(holds.values()) or 'none yet'}"
    if cfg.backend == "case" and not cfg.case_db and len(_named(cfg)) < len(_NAMES):
        line += _how_to_keep(cfg, folder, holds)
    log.info("%s", line)
    if cfg.backend != "elastic":
        _name_old_files(cfg, folder)
    return kept


def _how_to_keep(cfg, folder, holds):
    """What to start with so that this work stays with the case when evidence is added, or to find the
    work that was with the evidence as it was."""
    others = {}
    if not holds:                                   # its own folder holds nothing, then
        for path in sorted(glob.glob(os.path.normpath(os.path.join(glob.escape(cfg.work_dir), "threatbridge-*.db" + WORK)))):
            others[path[:-len(WORK)]] = ", ".join(_in(path).holds().values())
    others = "".join(f"\n  --db {db} ({what})" for db, what in others.items() if what)
    if others:
        return "\nThere is work on other evidence here. If this is one of those cases with evidence added, start with" + others
    return f"\nStart with --db {os.path.normpath(folder)[:-len(WORK)]} to keep them with the case when evidence is added."


def _name_old_files(cfg, folder):
    """Say so if the work folder has the files every case shared before each had its own."""
    named = {_NAMES[field] for field in _named(cfg)}
    if "compromised_file" in _named(cfg):                 # the log goes with the marks
        named.add(FILE)
    old = {path: what for path, what in _in(cfg.work_dir).holds().items() if os.path.basename(path) not in named}
    if old:
        log.warning("not used: marks, excludes and saved maps from before each case had its own\n%s\n"
                    "To use them for this case, stop the server and move them into the folder %s",
                    "\n".join(f"  {os.path.abspath(path)} ({what})" for path, what in old.items()), os.path.abspath(folder))


def own_files(cfg):
    """What a case's database file has beside it: not evidence, if it is in a folder of evidence."""
    return [cfg.case_db + end for end in ("", "-journal", ".lock", ".new", ".new-journal", WORK)] if cfg.case_db else []


def check_place(cfg):
    """Before a case is read: that nothing will be written among its evidence. SourceError unless the
    analyst put the database there; then a warning."""
    if cfg.case_db:
        folder, chosen = os.path.dirname(os.path.abspath(cfg.case_db)), True
    elif len(_named(cfg)) == len(_NAMES):
        return
    else:
        folder, chosen = cfg.work_dir, False
    folder = os.path.realpath(folder)
    for path in cfg.case_paths:
        evidence = os.path.realpath(path)
        if os.path.commonpath([evidence, folder]) != evidence:
            continue
        if not chosen:
            raise SourceError(f"{folder} is among the evidence, and marks, excludes and saved maps would be written "
                              "there.\nStart from another folder, or name a database file outside it with --db.")
        log.warning("%s: the case database, marks, excludes and saved maps are written among the evidence", folder)
        return


def check_case(cfg, before, now):
    """Before a case database is built anew: that the work beside it isn't another case's. `before` and
    `now` are the files (path, size) the database was made from and is to be made from; they are the
    same case's if it has at least half of those of the smaller of the two. SourceError if not."""
    before, now = (Counter((os.path.basename(p), size) for p, size in files) for files in (before, now))
    shared = (before & now).total()
    if not before or 2 * shared >= min(before.total(), now.total()):
        return
    kept = _in(cfg.case_db + WORK)._replace(**_named(cfg))
    holds = kept.holds()
    if holds:
        raise SourceError(
            f"{cfg.case_db} holds another case: of the {before.total()} evidence file(s) it was made from, {shared} "
            f"{'is' if shared == 1 else 'are'} here.\nIts work is kept beside it:\n"
            + "\n".join(f"  {path} ({what})" for path, what in holds.items())
            + "\nGive this case a database file of its own with --db (TB_CASE_DB). If it is the same case, delete "
              f"{cfg.case_db} and start again: it is made anew, and the work beside it stays.")
