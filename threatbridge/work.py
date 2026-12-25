"""The work done for a request (D43): it stops when nobody waits for it any more, and is done once
when several ask for the same.

Whatever may take long calls check() often. A request's Work knows whether its client is still
there; once it has gone (the analyst pressed Cancel, closed the map, or asked for something newer),
check() raises Unwanted. Outside a request (a case being built, the measurements) check() does
nothing.
"""
import select
import socket
import sqlite3
import ssl
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager

LOOK_EVERY = 0.1        # seconds between two looks at whether the client is still there
LONG = 300.0            # work projected to take more seconds than this asks first (D37)
JUDGE_AFTER = 10.0      # seconds of work before its time is projected
# Seconds a thread computes before others get a turn. Python's 5 ms make a request that needs many turns
# take half a second while a search runs; with this, it takes a tenth of that, and the search as long.
TURN = 0.0005

_doing = threading.local()


class Unwanted(Exception):
    """Nobody waits for this work any more."""

    def __init__(self):
        super().__init__("nobody waits for the answer any more")


class TooLong(Exception):
    """The work would take `seconds`, and nobody who asked for it said to go on regardless."""

    def __init__(self, seconds):
        super().__init__(f"this would take about {max(1, round(seconds / 60))} min; to do it anyway, "
                         "ask again with go_on=true")
        self.seconds = seconds


class Work:
    """One request's. `connection`: its client's socket, if known. patient: it said to go on, however
    long it takes."""

    def __init__(self, connection=None, patient=False):
        self.connection, self.patient = connection, patient
        self.missing = []               # what the answer lacks, as text (D58)
        self.started = self._look_at = time.monotonic()
        self._gone = False

    def gone(self):
        """Whether the client has closed its connection."""
        if not self._gone and self.connection is not None:
            self._gone = _closed(self.connection)
        return self._gone

    def look(self):
        """gone(), but only every LOOK_EVERY seconds: cheap enough for inner loops."""
        now = time.monotonic()
        if now < self._look_at:
            return False
        self._look_at = now + LOOK_EVERY
        return self.gone()


class _Shared(Work):
    """A search that several requests may wait for."""

    def __init__(self, first):
        super().__init__()
        self.waiting = [first]          # their Works; changed only under the Answers' lock
        self.done = threading.Event()
        self.answer = self.error = None

    def gone(self):
        self._gone = self._gone or all(w.gone() for w in list(self.waiting))
        return self._gone

    @property
    def patient(self):
        return any(w.patient for w in list(self.waiting))

    @patient.setter
    def patient(self, value):
        pass                            # only those who wait can say so


def _closed(connection):
    """Whether the other end has closed the connection (or its half of it)."""
    try:
        if hasattr(select, "POLLRDHUP"):                     # Linux: whatever is still to be read
            poll = select.poll()
            poll.register(connection, select.POLLRDHUP)
            return bool(poll.poll(0))
        if isinstance(connection, ssl.SSLSocket) or not select.select([connection], [], [], 0)[0]:
            return False                                     # over TLS, only reading would tell
        return connection.recv(1, socket.MSG_PEEK) == b""
    except (OSError, ValueError):                            # closed at this end
        return True


def current():
    """This thread's Work, or None."""
    return getattr(_doing, "work", None)


@contextmanager
def doing(work):
    """What this thread does meanwhile is done for `work`."""
    before = current()
    _doing.work = work
    try:
        yield work
    finally:
        _doing.work = before


def lacks(what):
    """The answer this thread is working out lacks something: say so with it."""
    work = current()
    if work is not None and what not in work.missing:
        work.missing.append(what)


def check():
    """Raise Unwanted if nobody waits for what this thread is doing."""
    work = getattr(_doing, "work", None)
    if work is not None and work.look():
        raise Unwanted


def project(done, total):
    """`done` of the `total` equal parts of this thread's work are done. Raises TooLong if at this
    rate all of it takes more than LONG, unless someone waiting for it said to go on."""
    work = current()
    if work is None or not done or work.patient:
        return
    spent = time.monotonic() - work.started
    if spent >= JUDGE_AFTER and spent / done * total > LONG:
        raise TooLong(spent / done * total)


def stoppable(conn):
    """Have queries on this SQLite connection stop, too, when nobody waits for them. They fail with
    SQLite's error for it: unwanted() tells it from others."""
    def stop():
        work = current()
        return work is not None and work.look()
    conn.set_progress_handler(stop, 100_000)                 # about a millisecond of work apart
    return conn


def unwanted(error):
    """Whether an exception only says that this thread's work was stopped."""
    work = current()
    return isinstance(error, Unwanted) or (isinstance(error, sqlite3.OperationalError) and work is not None and work.gone())


class Answers:
    """The last `keep` answers, by what was asked. What is asked for again while it is still being
    worked out is worked out once, for as long as anyone waits."""

    def __init__(self, keep):
        self.keep = keep
        self._lock = threading.Lock()
        self._kept, self._running = OrderedDict(), {}

    def get(self, key, search):
        """The answer to `key`, which must name everything it depends on: search(), if it isn't known
        yet."""
        me = current() or Work()
        while True:
            with self._lock:
                if key in self._kept:
                    self._kept.move_to_end(key)
                    return self._kept[key]
                shared = self._running.get(key)
                if shared is None:
                    mine = self._running[key] = _Shared(me)
                    break
                shared.waiting.append(me)
            while not shared.done.wait(LOOK_EVERY):          # another thread makes that search
                if me.gone():
                    with self._lock:
                        shared.waiting.remove(me)
                    raise Unwanted
            if shared.error is None:
                return shared.answer
            if not isinstance(shared.error, Unwanted):
                raise shared.error
            if me.gone():
                raise Unwanted
            # It was stopped just as this one joined: search anew.
        return self._search(key, search, mine)

    def _search(self, key, search, shared):
        try:
            with doing(shared):
                try:
                    shared.answer = search()
                except Exception as e:
                    if unwanted(e):
                        raise Unwanted from None
                    raise
        except BaseException as e:
            shared.error = e
            raise
        finally:
            with self._lock:
                del self._running[key]
                if shared.error is None:
                    self._kept[key] = shared.answer
                    while len(self._kept) > self.keep:
                        self._kept.popitem(last=False)
            shared.done.set()
        return shared.answer

    def __len__(self):
        """How many answers are kept."""
        return len(self._kept)

    def running(self):
        """How many searches are being made."""
        with self._lock:
            return len(self._running)

    def waiting(self, key=None):
        """How many requests wait for the search `key` (None: for any)."""
        with self._lock:
            return sum(len(s.waiting) for k, s in self._running.items() if key in (None, k))
