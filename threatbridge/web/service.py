"""What the requests are answered with: the settings, the backend, and what analysts share."""
import os

from flask import current_app, jsonify, request
from werkzeug.local import LocalProxy

from .. import filters, history, kept, work
from ..backends import Networks, make_backend
from ..compromised import CompromisedStore
from ..domains import DomainResolver
from ..excludes import ExcludeStore
from ..query import ValidationError, parse_network, parse_window
from ..sessions import SessionStore
from ..soc import Slots, SocClient
from . import limits


class NotSupported(Exception):
    pass


class Service:
    """Those not given are made from the settings."""

    def __init__(self, cfg, backend=None, excludes=None, compromised=None, resolver=None, soc=None, sessions=None):
        self.cfg = cfg
        self.backend = backend or make_backend(cfg)
        if not (excludes and compromised and sessions):
            places = kept.places(cfg, lambda: self.backend.evidence_tag())
            excludes = excludes or ExcludeStore(places.exclude_file)
            compromised = compromised or CompromisedStore(places.compromised_file)
            sessions = sessions or SessionStore(places.sessions_dir)
        self.excludes, self.compromised, self.sessions = excludes, compromised, sessions
        self.changes = history.History(history.beside(compromised.store.path))
        for store in (excludes, compromised, sessions):
            store.history = self.changes
        self.resolver = resolver or DomainResolver(
            getattr(self.backend, "dns", None), live=cfg.live_dns, ttl=cfg.dns_ttl, timeout=cfg.dns_timeout,
            answers=getattr(self.backend, "dns_answers", None))
        if soc is None and cfg.backend == "elastic" and cfg.soc_client_id and cfg.soc_client_secret:
            soc = SocClient(cfg)
        self.soc = soc
        shared = os.path.dirname(os.path.abspath(compromised.store.path))       # all workers use that folder
        self.downloads = Slots(shared, limits.MAX_PCAPS)
        self.max_window = parse_window(cfg.max_window)
        self.flags = filters.flag_limits(cfg)       # also checks TB_LONG_CONNECTION
        self.internal_nets = [_internal(net) for net in cfg.internal_nets]

    def exclusions(self):
        """The exclude list as IPs/CIDRs: domain names replaced by their addresses."""
        return self.resolver.expand(self.excludes.list())

    def inside(self):
        """The inside networks (TB_INTERNAL_NETS), to test addresses against."""
        return Networks(self.internal_nets)

    def span(self):
        """The first and last moment of the evidence (files), (None, None) without one."""
        return getattr(self.backend, "span", None) or (None, None)

    def require(self, method):
        """Refuse what the backend can't do."""
        if not hasattr(self.backend, method):
            raise NotSupported(f"not available with the {self.cfg.backend} backend; load evidence files with --case")


def _internal(net):
    try:
        return parse_network(net)
    except ValidationError:
        raise ValidationError(f"TB_INTERNAL_NETS: not an IP network: {net!r}")


# The service of the app that answers the request.
service = LocalProxy(lambda: current_app.extensions["threatbridge"])


def analyst():
    """Who asks, as the login or the client certificate names them."""
    return history.analyst(request.environ)


def found_so_far(**fields):
    """An answer about flows, with what it lacks if Security Onion could search only part of them (D58)."""
    return jsonify(**fields, incomplete=work.current().missing)
