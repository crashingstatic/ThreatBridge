"""Security Onion's own tools: a flow's packets, and searches in its console."""
from flask import Blueprint, Response, jsonify

from ..query import ValidationError, fmt_time, parse_es_id, parse_time, soc_host_query, soc_pivot_query, soc_url
from .asked import asked
from .service import NotSupported, analyst, service

routes = Blueprint("onion", __name__)


@routes.post("/api/pcap")
def pcap():
    """The PCAP of one Security Onion flow ({"id", "time"} from the flow list), extracted by
    its sensor through SOC's Connect API."""
    if service.soc is None:
        raise NotSupported("downloading PCAP needs Security Onion and a SOC API client: set "
                           "TB_SOC_CLIENT_ID and TB_SOC_CLIENT_SECRET (Security Onion Pro)")
    doc_id, time = parse_es_id(asked.body.get("id")), asked.body.get("time")
    if not (isinstance(time, str) and time.strip()):
        raise ValidationError("time (the flow's start) is required")
    when = fmt_time(parse_time(time))
    slot = service.downloads.take()
    try:
        chunks = service.soc.pcap(doc_id, when)
        service.changes.add(analyst(), "pcap", f"{doc_id}, a flow of {when}")
    except BaseException:
        slot.close()
        raise
    resp = Response(chunks, mimetype="application/vnd.tcpdump.pcap", headers={
        "Content-Disposition": f'attachment; filename="threatbridge-{doc_id}.pcap"'})
    resp.call_on_close(slot.close)
    return resp


@routes.get("/api/pivot")
def pivot():
    a = asked.ip("a")
    lo, hi = asked.time_range()
    if asked.get("b"):
        b, until = asked.ip("b"), min((t for t in (asked.time("until"), hi) if t), default=None)
        query = soc_pivot_query(service.cfg, a, b, until, lo)
    else:
        query = soc_host_query(service.cfg, a, lo, hi)
    return jsonify(query=query, url=soc_url(service.cfg, query))
