"""ThreatBridge web service: temporal connection map for Security Onion IOCs."""
import sys

from flask import Flask

from . import work
from .config import Config
from .local import install as install_local
from .web import about, connections, hosts, limits, onion, paths, server, shared
from .web.service import Service


def create_app(cfg=None, backend=None, excludes=None, local=None, **given):
    """The app. What isn't given is made from the settings (web/service.py).

    Authentication is mutual TLS, enforced by gunicorn (see gunicorn.conf.py); in local mode
    (python -m threatbridge, plain HTTP), `local` (a LocalAccess) checks the Host and the
    login token instead (D23)."""
    service = Service(cfg or Config.from_env(), backend, excludes, **given)
    sys.setswitchinterval(work.TURN)
    app = Flask(__name__, static_folder=about.STATIC, static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = limits.MAX_BODY
    app.extensions["threatbridge"] = service
    if local is not None:
        install_local(app, local)     # first: before any other check
    server.install(app)
    for part in (about, hosts, connections, paths, shared, onion):
        app.register_blueprint(part.routes)
    return app
