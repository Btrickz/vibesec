import httpx
import pytest

from vibesec.runtime.client import RuntimeClient, normalize_url


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.test",
        "javascript:alert(1)",
        "//example.test",
        "https://user:password@example.test",
        "https://example.test\\evil",
        "https://example.test/\n",
    ],
)
def test_invalid_url(url: str) -> None:
    with pytest.raises(ValueError):
        normalize_url(url)


def test_response_and_methods() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text="hello"))
    with RuntimeClient("https://example.test", transport=transport) as client:
        page = client.request(client.target_url)
        assert page and page.text == "hello"
        assert client.request(client.target_url, method="HEAD").body == b""
        with pytest.raises(ValueError):
            client.request(client.target_url, method="POST")


@pytest.mark.parametrize("error", [httpx.ConnectError, httpx.ReadTimeout])
def test_failure(error: type[httpx.HTTPError]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise error("Sensitive error details must not be reported")

    with RuntimeClient("https://example.test", transport=httpx.MockTransport(handler)) as client:
        assert client.request(client.target_url) is None
        assert client.warnings
        assert "Sensitive" not in repr(client.warnings)


@pytest.mark.parametrize(
    "location",
    ["https://other.test/", "http://example.test/", "https://example.test:444/", "//other.test/"],
)
def test_external_redirect_never_requested(location: str) -> None:
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(302, headers={"Location": location})

    with RuntimeClient("https://example.test", transport=httpx.MockTransport(handler)) as client:
        assert client.request(client.target_url).status_code == 302
        assert len(requests) == 1
        assert client.warnings


def test_same_origin_redirect_no_cookie_replay() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert "cookie" not in request.headers
        if request.url.path == "/":
            return httpx.Response(302, headers={"Location": "/final", "Set-Cookie": "sid=private"})
        return httpx.Response(200, text="ok")

    with RuntimeClient("https://example.test", transport=httpx.MockTransport(handler)) as client:
        assert client.request(client.target_url).url == "https://example.test/final"
        assert client.requests == 2


def test_size_limit_and_request_budget() -> None:
    with RuntimeClient(
        "https://example.test",
        max_bytes=10,
        max_requests=1,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=b"x" * 20)),
    ) as client:
        page = client.request(client.target_url)
        assert page.truncated and len(page.body) == 10
        assert client.request(client.target_url) is None


def test_loop_is_bounded() -> None:
    transport = httpx.MockTransport(lambda _: httpx.Response(302, headers={"Location": "/"}))
    with RuntimeClient("https://example.test", transport=transport) as client:
        assert client.request(client.target_url) is None
        assert client.requests == 1


def test_encoded_path_preserved_and_default_port_normalized() -> None:
    assert normalize_url("https://EXAMPLE.test:443/a%2Fb#fragment") == "https://example.test/a%2Fb"


def test_redirect_to_action_not_requested() -> None:
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request.url.path)
        return httpx.Response(302, headers={"Location": "/delete"})

    with RuntimeClient("https://example.test", transport=httpx.MockTransport(handler)) as client:
        assert client.request(client.target_url) is None
        assert requests == ["/"]


def test_streamed_body_limit() -> None:
    class Stream(httpx.SyncByteStream):
        def __iter__(self):
            yield b"first"
            yield b"second"
            raise AssertionError("Reader should stop at the limit")

    transport = httpx.MockTransport(lambda _: httpx.Response(200, stream=Stream()))
    with RuntimeClient("https://example.test", max_bytes=6, transport=transport) as client:
        page = client.request(client.target_url)
        assert page.body == b"firsts"
        assert page.truncated
