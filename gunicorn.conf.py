"""gunicorn config: HTTPS with mandatory client certificates (mutual TLS)."""
import logging
import os
import ssl

bind = f"0.0.0.0:{os.environ.get('TB_PORT', '5443')}"
workers = int(os.environ.get("TB_WORKERS", "2"))
threads = 16   # a long search keeps one; the others go on answering
timeout = 120  # a worker that shows no sign of life for this long is replaced. It is no limit on requests.
wsgi_app = "threatbridge.app:create_app()"
accesslog = "-"
limit_request_line = 8190  # the longest gunicorn takes, for one long filter; many travel in a POST

# ThreatBridge's own log (what it reads, every change to what the analysts share, what fails), with gunicorn's.
logging.basicConfig(level=logging.INFO, format="[%(asctime)s] [%(process)d] [%(levelname)s] %(message)s")

certfile = os.environ.get("TB_TLS_CERT", "/certs/server.crt")
keyfile = os.environ.get("TB_TLS_KEY", "/certs/server.key")
ca_certs = os.environ.get("TB_TLS_CLIENT_CA", "/certs/ca.crt")
cert_reqs = ssl.CERT_REQUIRED  # no valid client cert -> TLS handshake fails
