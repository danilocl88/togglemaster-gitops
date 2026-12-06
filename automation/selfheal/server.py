"""Authenticated, allowlisted lab remediation webhook."""
import datetime as dt
import hashlib
import json
import os
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
API = "https://kubernetes.default.svc/apis/apps/v1/namespaces/togglemaster/deployments/auth-service"
TLS = ssl.create_default_context(cafile=str(SA / "ca.crt"))
TOKEN = os.environ["SELFHEAL_TOKEN"]
if len(TOKEN) < 32:
    raise RuntimeError("SELFHEAL_TOKEN must contain at least 32 characters")
LOCK = threading.Lock()
EXPECTED = {"alertname": "AuthHigh5xx", "service_name": "auth-service",
            "namespace": "togglemaster", "environment": "academy", "selfheal": "true",
            "severity": "critical"}

def log(event, **fields):
    print(json.dumps({"time": dt.datetime.now(dt.timezone.utc).isoformat(),
                      "event": event, **fields}), flush=True)

def api(method, payload=None):
    headers = {"Authorization": "Bearer " + (SA / "token").read_text().strip()}
    data = None if payload is None else json.dumps(payload).encode()
    if data is not None:
        headers["Content-Type"] = "application/json-patch+json"
    req = urllib.request.Request(API, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, context=TLS, timeout=10) as response:
        return json.load(response)

def verify(generation, incident):
    try:
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            obj = api("GET")
            s = obj.get("status", {})
            n = obj["spec"].get("replicas", 1)
            if (s.get("observedGeneration", 0) >= generation and
                s.get("updatedReplicas", 0) == n and s.get("availableReplicas", 0) == n
                and s.get("replicas", 0) == n):
                log("rollout_verified", incident=incident, generation=generation)
                return
            time.sleep(5)
        log("rollout_timeout", incident=incident)
    except Exception as exc:
        log("rollout_check_failed", error=type(exc).__name__)

def act(alert):
    start = str(alert["startsAt"])
    stamp = dt.datetime.fromisoformat(start.replace("Z", "+00:00"))
    age = (dt.datetime.now(dt.timezone.utc) - stamp).total_seconds()
    fingerprint = str(alert["fingerprint"])
    if not fingerprint or len(fingerprint) > 128 or not -60 <= age <= 3600:
        raise ValueError("invalid or stale alert")
    incident = hashlib.sha256((fingerprint + start).encode()).hexdigest()
    with LOCK:
        obj = api("GET")
        m = obj["metadata"]
        annotations = dict(m.get("annotations", {}))
        now = int(time.time())
        if (annotations.get("selfheal.togglemaster/incident") == incident or
            now - int(annotations.get("selfheal.togglemaster/last-run", "0")) < 600):
            log("ignored_duplicate_or_cooldown", incident=incident)
            return "ignored"
        annotations.update({"selfheal.togglemaster/incident": incident,
                            "selfheal.togglemaster/last-run": str(now)})
        pod_annotations = dict(obj["spec"]["template"]["metadata"].get("annotations", {}))
        pod_annotations["kubectl.kubernetes.io/restartedAt"] = dt.datetime.now(dt.timezone.utc).isoformat()
        patch = [{"op": "test", "path": "/metadata/resourceVersion", "value": m["resourceVersion"]},
                 {"op": "add", "path": "/metadata/annotations", "value": annotations},
                 {"op": "add", "path": "/spec/template/metadata/annotations", "value": pod_annotations}]
        updated = api("PATCH", patch)
        generation = updated["metadata"]["generation"]
        log("restart_patch_applied", incident=incident, generation=generation)
        threading.Thread(target=verify, args=(generation, incident), daemon=True).start()
        return "restart_requested"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, result):
        data = json.dumps({"result": result}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(200 if self.path == "/health" else 404, "alive")

    def do_POST(self):
        if self.path != "/alert":
            return self.reply(404, "not_found")
        if not secrets.compare_digest(self.headers.get("Authorization", ""), "Bearer " + TOKEN):
            return self.reply(401, "unauthorized")
        try:
            self.connection.settimeout(10)
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 65536:
                return self.reply(413, "invalid_size")
            payload = json.loads(self.rfile.read(size))
            alerts = payload.get("alerts", [])
            if not isinstance(alerts, list) or len(alerts) > 20:
                return self.reply(400, "invalid_alerts")
            if os.getenv("SELFHEAL_ENABLED") != "true":
                return self.reply(200, "disabled")
            for alert in alerts:
                if (isinstance(alert, dict) and alert.get("status") == "firing" and
                    all(alert.get("labels", {}).get(k) == v for k, v in EXPECTED.items())):
                    log("webhook_accepted", service="auth-service")
                    return self.reply(200, act(alert))
            return self.reply(200, "not_allowed")
        except (ValueError, KeyError, TypeError, AttributeError):
            return self.reply(400, "invalid_payload")
        except (urllib.error.URLError, TimeoutError):
            log("kubernetes_error")
            return self.reply(503, "kubernetes_error")

if __name__ == "__main__":
    log("server_started")
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
