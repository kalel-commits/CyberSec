"""One-shot set-up for the demo: create the shop's site in ThreatLens (as the admin), learn its normal traffic
from the sample week, and hand the site key to the agent through a shared volume. Safe to run again: an existing
site and key are kept. Standard library only."""
from __future__ import annotations

import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid

URL = os.environ.get("THREATLENS_URL", "http://threatlens:7860").rstrip("/")
SITE_NAME = os.environ.get("DEMO_SITE_NAME", "Live demo shop")
KEY_FILE = os.environ.get("KEY_FILE", "/keys/site.key")
SAMPLE = os.environ.get("NORMAL_SAMPLE", "/app/data/samples/normal_traffic.log")
AGENT_UID = 1000  # the image's unprivileged user, which the agent runs as

opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(method: str, path: str, body: dict | None = None, raw: bytes | None = None, content_type: str | None = None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    headers = {"X-Requested-With": "threatlens"}
    if data is not None:
        headers["Content-Type"] = content_type or "application/json"
    req = urllib.request.Request(URL + path, data=data, method=method, headers=headers)
    with opener.open(req, timeout=60) as response:
        return json.loads(response.read() or b"null")


def wait_for_threatlens(seconds: int = 300) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(URL + "/api/health", timeout=5) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(2)
    sys.exit("ThreatLens did not become healthy in time")


def write_key(key: str) -> None:
    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    tmp = KEY_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        os.chown(tmp, AGENT_UID, AGENT_UID)
    os.replace(tmp, KEY_FILE)


def learn_baseline(site_id: str) -> None:
    boundary = uuid.uuid4().hex
    with open(SAMPLE, "rb") as f:
        sample = f.read()
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"normal_traffic.log\"\r\n"
            f"Content-Type: text/plain\r\n\r\n").encode() + sample + f"\r\n--{boundary}--\r\n".encode()
    call("POST", f"/api/baseline?site_id={site_id}", raw=body, content_type=f"multipart/form-data; boundary={boundary}")
    print("Learned the shop's normal traffic from the sample week")


def prepare_state_dir() -> None:
    """The agent saves its place in the log here; it runs unprivileged, so the folder must be its own."""
    state = os.environ.get("STATE_DIR")
    if state and hasattr(os, "geteuid") and os.geteuid() == 0:
        os.makedirs(state, exist_ok=True)
        os.chown(state, AGENT_UID, AGENT_UID)


def main() -> None:
    prepare_state_dir()
    wait_for_threatlens()
    try:
        call("POST", "/api/auth/login",
             {"username": os.environ["ADMIN_USERNAME"], "password": os.environ["ADMIN_PASSWORD"]})
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 429):
            sys.exit("The admin login was refused. The admin account is created on the first start only, so a "
                     "password changed in demo/.env later doesn't apply to it. Start fresh with "
                     "`docker compose down -v`, or put the original password back.")
        raise
    site = next((s for s in call("GET", "/api/sites") if s["name"] == SITE_NAME), None)
    have_key = os.path.exists(KEY_FILE) and os.path.getsize(KEY_FILE) > 0
    if site is None:
        created = call("POST", "/api/sites", {"name": SITE_NAME})
        site = created["site"]
        write_key(created["key"])
        print(f"Created site {SITE_NAME!r}")
    elif not have_key:
        write_key(call("POST", f"/api/sites/{site['id']}/rotate-key")["key"])
        print(f"Site {SITE_NAME!r} exists; issued it a new key")
    else:
        print(f"Site {SITE_NAME!r} and its key are already set up")
    if not call("GET", f"/api/baseline?site_id={site['id']}").get("learned"):
        learn_baseline(site["id"])
    print("Demo ready: http://127.0.0.1:7860 (shop: http://127.0.0.1:8080)")


if __name__ == "__main__":
    main()
