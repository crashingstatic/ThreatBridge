"""Security Onion for the browser test (ui_onion.mjs): Elasticsearch (elastic.py) and SOC's Connect API over HTTP.
    python tests/fake_onion.py PORT
A POST to /control sets what is wrong with it: {"down": shards that fail, "slow": true, "sensor": seconds it takes}."""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from elastic import Elastic                                                                      # noqa: E402

HOST = "10.0.0.5"


def record(src, dst, at, **more):
    return {"event.dataset": "zeek.conn", "@timestamp": f"2024-05-01T12:{at // 60:02d}:{at % 60:02d}.000Z", "source.ip": src,
            "destination.ip": dst, "source.port": 50000, "destination.port": 445, "network.transport": "tcp", "network.protocol": "smb",
            "event.duration": 1.5, "client.packets": 3, "server.packets": 2, "client.ip_bytes": 100, "server.ip_bytes": 20,
            "connection.state": "SF", "observer.name": "so-1", "log.id.uid": "C1", "network.community_id": "1:x=", **more}


def records():
    # 10.0.1.1 was seen by two sensors, in 60 flows at the same second each; the others by one, once.
    docs = [record("10.0.1.1", HOST, 60, **{"observer.name": name, "log.id.uid": f"C{i:02d}"}) for i in range(60) for name in ("so-1", "so-2")]
    docs += [record(f"10.0.1.{i}", HOST, 60 * i, **{"log.id.uid": f"D{i}"}) for i in range(2, 9)]
    docs += [record("10.0.1.3", "10.0.2.2", 30, **{"log.id.uid": "E"})]
    docs += [record("10.0.3.1", "10.0.3.2", at, **{"observer.name": name, "log.id.uid": f"F{at}"}) for at, name in ((60, "so-1"), (90, "so-1"), (120, "so-2"))]
    return docs + [{"event.dataset": "zeek.dns", "@timestamp": "2024-05-01T12:00:00.000Z", "dns.query.name": "wsus.test",
                    "dns.resolved_ip": ["10.0.1.8"]}]


class Onion(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    es, sensor, jobs, lock = Elastic(records(), shards=4), {"seconds": 0}, {}, threading.Lock()

    def log_message(self, *args):
        pass

    def answer(self, body, status=200, kind="application/json", **headers):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        for name, value in {"Content-Type": kind, "Content-Length": str(len(data)), **headers}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        asked = dict(parse_qsl(url.query))
        if url.path.endswith("/_field_caps"):
            return self.answer(self.es.get(url.path, asked, 1).json())
        if url.path == "/connect/joblookup/":
            with self.lock:
                self.jobs[len(self.jobs) + 1] = time.monotonic()
                return self.answer({}, 302, Location=f"/#/job/{len(self.jobs)}")
        job = int(url.path.rsplit("/", 1)[1])
        if url.path.startswith("/connect/job/"):
            return self.answer({"id": job, "status": int(time.monotonic() - self.jobs[job] >= self.sensor["seconds"])})
        return self.answer(b"\xd4\xc3\xb2\xa1packets", kind="application/octet-stream")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if url.path == "/oauth2/token":
            return self.answer({"access_token": "t", "expires_in": 3600})
        body = json.loads(body)
        if url.path == "/control":
            self.sensor["seconds"] = body.pop("sensor", 0)
            self.es.down, self.es.slow = body.get("down", 0), body.get("slow", False)
            return self.answer({})
        with self.lock:
            answer = self.es.post(url.path, body, 1, dict(parse_qsl(url.query)))
        return self.answer(answer.json(), answer.status_code)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Onion).serve_forever()
