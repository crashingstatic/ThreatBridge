"""A JSON file shared by gunicorn workers: locked read-modify-write, atomic replace."""
import contextlib
import fcntl
import json
import os
import tempfile


class StoreError(RuntimeError):
    """The shared file can't be read, or can't be written; it is left as it is for someone to fix."""


@contextlib.contextmanager
def locked(path):
    """Hold the lock file `path`. flock on a file opened for each call excludes gunicorn's other worker
    processes and this process's other threads alike."""
    with cant_write(path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        fh = open(path, "a")
    with fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


@contextlib.contextmanager
def cant_write(path):
    """An error of the disk (full, read-only, failing) while writing `path`, told as a StoreError."""
    try:
        yield
    except OSError as e:
        raise StoreError(f"{path} can't be written: {e.strerror or e}. Nothing was changed.")


class JsonStore:
    def __init__(self, path, *keys):
        self.path = path
        self.keys = keys          # the top-level lists in the file, e.g. {"entries": [...]}

    def read_all(self):
        """{key: list} for every list the file holds, for reading: it takes no lock, as the file is
        replaced in one step, and writes nothing."""
        return self._load()

    @contextlib.contextmanager
    def locked(self, done=()):
        """Yield the (first) list; if the block changes it in place, it is written back."""
        with self.locked_all(done) as lists:
            yield lists[self.keys[0]]

    @contextlib.contextmanager
    def locked_all(self, done=()):
        """Yield {key: list} for every list the file holds; changed in place, they are written
        back together. Then each function in `done` is called, before anyone else can change them."""
        with locked(self.path + ".lock"):
            lists = self._load()
            before = json.dumps(lists)
            yield lists
            if json.dumps(lists) != before:
                write_atomically(self.path, json.dumps(lists, indent=2))
                for tell in done:
                    tell()

    def _load(self):
        """{key: list} from the file: empty lists if there is no file; StoreError if it isn't
        JSON or a key isn't a list."""
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return {k: [] for k in self.keys}
        except (ValueError, RecursionError) as e:
            raise StoreError(f"{self.path} is not valid JSON ({e}); fix or remove it")
        lists = {}
        for key in self.keys:
            items = data.get(key, []) if isinstance(data, dict) else None
            if not isinstance(items, list):
                raise StoreError(f'{self.path} should hold {{"{key}": [...]}}; fix or remove it')
            lists[key] = items
        return lists


def write_atomically(path, text):
    """Replace the file at `path` with `text` in one step: readers see the old or the new contents, never
    part of either, and so does whoever starts after a power cut. If it fails (StoreError), the old file is
    as it was and nothing is left behind."""
    folder = os.path.dirname(os.path.abspath(path))
    with cant_write(path):
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tb-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    with contextlib.suppress(OSError):          # the rename itself, where the file system can: without it, a power
        fd = os.open(folder, os.O_RDONLY)       # cut may leave the old file, whole
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
