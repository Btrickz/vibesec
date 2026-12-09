"""Bounded same-origin anchor traversal; no forms or JavaScript execution."""

from collections import deque
from collections.abc import Iterator
from html.parser import HTMLParser
from urllib.parse import urljoin

from vibesec import config
from vibesec.runtime.client import RuntimeClient, RuntimePage, normalize_url, safe_navigation


class Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self.links.extend(value for name, value in attrs if name == "href" and value)


def crawl(
    client: RuntimeClient,
    *,
    max_depth: int = config.MAX_CRAWL_DEPTH,
    max_pages: int = config.MAX_CRAWL_PAGES,
) -> Iterator[RuntimePage]:
    queue = deque([(client.target_url, 0)])
    scheduled = {client.target_url}
    visited: set[str] = set()
    attempts = 0
    while queue and attempts < max_pages:
        url, depth = queue.popleft()
        if url in visited or not safe_navigation(url):
            continue
        visited.add(url)
        attempts += 1
        page = client.request(url)
        if page is None:
            continue
        already_seen = page.url in visited and page.url != url
        visited.add(page.url)
        if already_seen:
            continue
        yield page
        if depth >= max_depth or not 200 <= page.status_code < 300:
            continue
        if page.content_type not in {"text/html", "application/xhtml+xml"}:
            continue
        parser = Links()
        parser.feed(page.text)
        for href in parser.links:
            try:
                candidate = normalize_url(urljoin(page.url, href))
            except ValueError:
                continue
            if (
                client.in_scope(candidate)
                and safe_navigation(candidate)
                and candidate not in scheduled
                and candidate not in visited
                and len(scheduled) < max_pages
            ):
                scheduled.add(candidate)
                queue.append((candidate, depth + 1))
