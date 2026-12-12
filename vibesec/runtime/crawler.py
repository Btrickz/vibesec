"""Bounded anchor traversal with conservative query budgets and explicit coverage."""

from collections import Counter, deque
from collections.abc import Iterator
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from vibesec import config
from vibesec.runtime.client import RuntimeClient, RuntimePage, normalize_url, safe_navigation


class Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self.links.extend(value for name, value in attrs if name == "href" and value)


def navigation_key(url: str) -> str:
    """Ignore only conventional tracking keys; retain meaningful parameter order/values."""
    parsed = urlsplit(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    kept = [
        (key, value)
        for key, value in pairs
        if not key.lower().startswith("utm_") and key.lower() not in {"gclid", "fbclid"}
    ]
    query = parsed.query if len(kept) == len(pairs) else urlencode(kept)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, ""))


def crawl(
    client: RuntimeClient,
    *,
    max_depth: int = config.MAX_CRAWL_DEPTH,
    max_pages: int = config.MAX_CRAWL_PAGES,
    max_query_variants: int = config.MAX_QUERY_VARIANTS,
) -> Iterator[RuntimePage]:
    def limit(name: str) -> None:
        if name not in client.coverage.crawl_limits_reached:
            client.coverage.crawl_limits_reached.append(name)
        client.warn(f"Crawl {name} limit reached; not all eligible links were visited.")

    if not safe_navigation(client.target_url):
        client.warn("Seed URL was skipped by navigation safety policy; crawl did not run.")
        return
    if max_pages <= 0:
        limit("page")
        return
    queue = deque([(client.target_url, 0)])
    scheduled = {navigation_key(client.target_url)}
    visited: set[str] = set()
    variants: Counter[str] = Counter()
    attempts = 0
    while queue and attempts < max_pages:
        url, depth = queue.popleft()
        if url in visited:
            continue
        attempts += 1
        page = client.request(url, skip_urls=visited)
        visited.add(url)
        if page is None:
            continue
        if page.url in visited and page.url != url or page.body_state == "cached":
            continue
        visited.add(page.url)
        yield page
        if (
            not 200 <= page.status_code < 300
            or page.content_type not in {"text/html", "application/xhtml+xml"}
            or page.body_state not in {"available", "truncated"}
        ):
            continue
        client.coverage.html_pages_crawled += 1
        parser = Links()
        try:
            parser.feed(page.text)
        except (ValueError, AssertionError):
            client.warn("HTML content could not be parsed; linked-page coverage is incomplete.")
            continue
        for href in parser.links:
            try:
                candidate = normalize_url(urljoin(page.url, href))
            except ValueError:
                continue
            key = navigation_key(candidate)
            if (
                not client.in_scope(candidate)
                or not safe_navigation(candidate)
                or key in scheduled
                or candidate in visited
            ):
                continue
            if depth >= max_depth:
                limit("depth")
                continue
            if len(scheduled) >= max_pages:
                limit("page")
                continue
            parsed = urlsplit(candidate)
            variant_group = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
            if parsed.query and variants[variant_group] >= max_query_variants:
                limit("query-variation")
                continue
            if parsed.query:
                variants[variant_group] += 1
            scheduled.add(key)
            # Keep the actual request URL; tracking-insensitive keys are for scheduling only.
            queue.append((candidate, depth + 1))
    if queue:
        limit("page")
