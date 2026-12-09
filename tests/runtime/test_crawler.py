import httpx
import pytest

from vibesec.runtime.client import RuntimeClient
from vibesec.runtime.crawler import crawl


def test_same_origin_links_and_fragments() -> None:
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text="""
            <a href="/about#one">one</a><a href="/about#two">two</a>
            <a href="https://other.test">external</a><a href="mailto:a@b.test">mail</a>
            <a href="javascript:void(0)">js</a><a href="data:text/html,test">data</a>
            <a href="tel:1234">tel</a><a href="/logout">logout</a>
            <form action="/submit"></form><a href="/?action=delete">action</a>
        """,
        )

    with RuntimeClient("https://example.test", transport=httpx.MockTransport(handler)) as client:
        pages = list(crawl(client))
    assert [p.url for p in pages] == ["https://example.test/", "https://example.test/about"]
    assert requests == [p.url for p in pages]


@pytest.mark.parametrize("depth, limit, count", [(0, 50, 1), (1, 50, 2), (5, 2, 2)])
def test_crawl_bounds(depth: int, limit: int, count: int) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        number = int(request.url.path.strip("/") or "0")
        return httpx.Response(
            200, headers={"Content-Type": "text/html"}, text=f'<a href="/{number + 1}">next</a>'
        )

    with RuntimeClient("https://example.test", transport=httpx.MockTransport(handler)) as client:
        assert len(list(crawl(client, max_depth=depth, max_pages=limit))) == count
