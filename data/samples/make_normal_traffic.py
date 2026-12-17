"""Generate normal_traffic.log: a week of ordinary browsing of the demo shop, for learning a baseline.

    python data/samples/make_normal_traffic.py   # deterministic (fixed seed)
"""
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote_plus

rng = random.Random(7)
UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
]
WORDS = ["running", "shoes", "trail", "red", "blue", "jacket", "socks", "size", "10", "waterproof", "kids", "sale"]
FILES = ["invoice-2026-11.pdf", "manual.pdf", "size-guide.pdf", "returns_form.pdf", "catalogue-winter.pdf"]
HOSTS = ["8.8.8.8", "1.1.1.1", "example.com", "status.example.org", "10.0.0.12"]


def request() -> tuple[str, str, int]:
    roll = rng.random()
    if roll < 0.30:
        path = f"/products?id={rng.randint(1, 40)}"
        if rng.random() < 0.4:
            path += "&sort=" + rng.choice(["price", "name", "new"])
        return "GET", path, 200
    if roll < 0.45:
        q = " ".join(rng.sample(WORDS, rng.randint(1, 3)))
        return "GET", "/search?q=" + quote_plus(q), 200
    if roll < 0.52:
        return "GET", "/download?file=" + rng.choice(FILES), 200
    if roll < 0.57:
        return "GET", "/tools/ping?host=" + rng.choice(HOSTS), 200
    if roll < 0.65:
        return "POST", f"/api/orders?qty={rng.randint(1, 5)}", 201
    if roll < 0.70:
        return "GET", f"/api/report?month={rng.randint(1, 12)}", 200
    if roll < 0.75:
        return "GET", f"/api/fetch-image?url=https://cdn.example.com/img/{rng.randint(100, 999)}.jpg", 200
    if roll < 0.82:
        return "POST", "/login", rng.choice([302, 302, 302, 401])
    return "GET", rng.choice(["/", "/cart", "/account", "/about", "/static/app.js", "/favicon.ico"]), 200


def main() -> None:
    start = datetime(2026, 12, 8, 8, 0, tzinfo=timezone.utc)
    lines = []
    for i in range(1500):
        t = start + timedelta(seconds=i * 400 + rng.randint(0, 300))
        method, path, status = request()
        ip = f"192.0.2.{rng.randint(10, 250)}"
        lines.append(f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S %z")}] "{method} {path} HTTP/1.1" '
                     f'{status} {rng.randint(300, 9000)} "-" "{rng.choice(UAS)}"')
    Path(__file__).with_name("normal_traffic.log").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
