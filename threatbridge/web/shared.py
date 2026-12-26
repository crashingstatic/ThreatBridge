"""What analysts share: the exclude list, the marks, saved maps, and who changed them."""
from flask import Blueprint, jsonify, request

from .. import history
from ..query import parse_exclude
from .asked import asked
from .service import analyst, service

routes = Blueprint("shared", __name__)


def _excludes(**extra):
    added = service.excludes.view()
    return jsonify(entries=list(added), added=added, resolved=service.resolver.describe(list(added)), **extra)


@routes.get("/api/excludes")
def excludes():
    return _excludes()


@routes.post("/api/excludes")
def add_exclude():
    entry = parse_exclude(asked.body.get("entry"))
    service.excludes.add(entry, by=analyst())
    return _excludes(entry=entry)


@routes.delete("/api/excludes")
def remove_exclude():
    service.excludes.remove(asked.body.get("entry"), by=analyst())
    return _excludes()


@routes.get("/api/compromised")
def marks():
    return jsonify(service.compromised.list())


@routes.post("/api/compromised")
def mark():
    ip, time, note, since = (asked.body.get(k) for k in ("ip", "time", "note", "since"))
    return jsonify(service.compromised.mark(ip, time, note, since, by=analyst()))


@routes.delete("/api/compromised")
def unmark():
    return jsonify(service.compromised.unmark(asked.body.get("ip"), by=analyst()))


@routes.put("/api/compromised")
def replace_marks():
    return jsonify(service.compromised.replace(asked.body, asked.body.get("version"), by=analyst()))


@routes.post("/api/compromised/flows")
def mark_flow():
    return jsonify(service.compromised.mark_flow(asked.body, by=analyst()))


@routes.delete("/api/compromised/flows")
def unmark_flow():
    return jsonify(service.compromised.unmark_flow(asked.body, by=analyst()))


@routes.get("/api/sessions")
def saved_maps():
    """The saved maps, or with ?name= the one saved under that name."""
    if "name" in request.args:
        return jsonify(service.sessions.get(request.args["name"]))
    return jsonify(sessions=service.sessions.list())


@routes.post("/api/sessions")
def save_map():
    body = asked.body
    saved = service.sessions.save(body.get("name"), body.get("map"), replaces=body.get("replaces"), by=analyst())
    return jsonify(**saved, sessions=service.sessions.list())


@routes.delete("/api/sessions")
def delete_map():
    service.sessions.delete(asked.body.get("name"), saved=asked.body.get("saved"), by=analyst())
    return jsonify(sessions=service.sessions.list())


@routes.get("/api/changes")
def changes():
    """What analysts changed of what they share, the latest first, and who did (D56)."""
    latest, total = service.changes.last(history.MAX_CHANGES)
    return jsonify(changes=latest, total=total)
