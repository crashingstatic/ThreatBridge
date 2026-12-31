"""What every request goes through, and how what goes wrong is told: always as JSON."""
import logging
import sqlite3

from flask import g, jsonify, request
from werkzeug.exceptions import HTTPException

from .. import work
from ..backends import BackendError
from ..compromised import Outdated
from ..jsonstore import StoreError
from ..query import ValidationError
from ..sessions import Conflict, NotFound
from ..soc import Busy
from . import limits
from .service import NotSupported

log = logging.getLogger("threatbridge")
CONTENT_SECURITY_POLICY = ("default-src 'self'; style-src 'self'; script-src 'self'; "
                           "img-src 'self' data:; frame-ancestors 'none'")


def install(app):
    app.before_request(_own_page)
    app.before_request(_begin)
    app.teardown_request(_end)
    app.after_request(_headers)
    for error, status in ((ValidationError, 400), (NotFound, 404), (Outdated, 409), (NotSupported, 501), (Busy, 503)):
        app.register_error_handler(error, lambda e, status=status: (jsonify(error=str(e)), status))
    app.register_error_handler(HTTPException, _http_error)
    app.register_error_handler(Conflict, lambda e: (jsonify(error=str(e), there=e.there), 409))
    app.register_error_handler(work.TooLong, lambda e: (jsonify(error=str(e), seconds=round(e.seconds)), 409))
    for error in (work.Unwanted, sqlite3.OperationalError):
        app.register_error_handler(error, _unwanted)
    app.register_error_handler(StoreError, _store_error)
    app.register_error_handler(BackendError, _backend_error)


def _own_page():
    # Browsers send the client cert on cross-site requests too. Require a custom
    # header on writes: cross-origin pages cannot set it without a CORS preflight,
    # which this app never approves.
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("X-ThreatBridge") != "1":
        return jsonify(error="missing X-ThreatBridge header"), 403
    return None


def _begin():
    # Both servers tell which connection a request came over: its end is how Cancel arrives (D43).
    connection = request.environ.get("gunicorn.socket") or request.environ.get("werkzeug.socket")
    g.doing = work.doing(work.Work(connection))
    g.doing.__enter__()


def _end(_):
    if "doing" in g:
        g.pop("doing").__exit__(None, None, None)


def _headers(resp):
    resp.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


def _http_error(e):
    """Everything else that ends a request, a fault of the server's own (logged) too: as JSON, like the rest."""
    text = f"the request is larger than {limits.MAX_BODY // 2**20} MB" if e.code == 413 else \
        "the server failed; its log says how" if e.code == 500 else e.description
    return jsonify(error=text), e.code


def _unwanted(e):
    if not work.unwanted(e):
        raise e
    log.info("%s %s stopped: nobody waits for the answer", request.method, request.path)
    return "", 499             # as nginx logs it; there is nobody to read it


def _store_error(e):
    log.error("%s", e)
    return jsonify(error=str(e)), 500


def _backend_error(e):
    log.warning("backend error: %s", e)
    return jsonify(error=str(e)), 502
