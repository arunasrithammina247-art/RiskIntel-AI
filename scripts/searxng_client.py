
import os
import json

from pathlib import Path
from urllib.parse import urlencode, urlparse
from urllib.request import urlopen, Request
from dotenv import load_dotenv


ROOT = Path(__file__).resolve().parents[1]

load_dotenv(
    ROOT / ".env",
    override=False,
    interpolate=False
)

SEARXNG_URL = os.environ["SEARXNG_URL"]

MAX_RESULTS = int(
    os.getenv("SEARXNG_MAX_RESULTS", "5")
)

TIMEOUT = int(
    os.getenv("SEARXNG_TIMEOUT", "60")
)


def search_vulnerability(query):

    if not query.strip():
        raise ValueError("Search query is empty")

    params = urlencode({
        "q": query,
        "format": "json",
        "categories": "general"
    })

    url = f"{SEARXNG_URL.rstrip('/')}/search?{params}"

    request = Request(
        url,
        headers={"Accept": "application/json"}
    )

    with urlopen(request, timeout=TIMEOUT) as response:
        data = json.loads(
            response.read().decode("utf-8")
        )

    results = []
    seen_urls = set()

    for item in data.get("results", []):

        link = item.get("url", "")

        parsed = urlparse(link)

        if parsed.scheme != "https":
            continue

        if not parsed.hostname or "." not in parsed.hostname:
            continue

        if link in seen_urls:
            continue

        seen_urls.add(link)

        results.append({
            "title": item.get("title", ""),
            "url": link,
            "content": item.get("content", "")
        })

        if len(results) >= MAX_RESULTS:
            break

    return results


if __name__ == "__main__":

    print("Testing SearXNG...")

    results = search_vulnerability(
        "SQL injection prevention OWASP CWE"
    )

    print("Results received:", len(results))

    print(json.dumps(
        results,
        indent=4,
        ensure_ascii=False
    ))

    if results:
        print("[PASS] SearXNG integration working")
    else:
        print("[FAIL] No search results received")
        raise SystemExit(1)
