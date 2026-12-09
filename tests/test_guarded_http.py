"""The guarded transport, with a fake resolver and a fake socket layer (no real network)."""

# The fakes implement httpcore interfaces whose methods take a `timeout` parameter.
# ruff: noqa: ASYNC109

import ssl
from collections.abc import Sequence

import httpcore
import httpx
import pytest

from studylife_telegram.guarded_http import (
    AddressRefused,
    GuardedBackend,
    GuardedTransport,
    RedirectRefused,
    ResponseTooLarge,
    transport_for,
)
from studylife_telegram.instance_guard import Admission

PUBLIC = "93.184.216.34"
HOST = "study.someuni.edu"


def http_reply(status: int = 200, body: bytes = b"[]", extra: bytes = b"") -> bytes:
    head = f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n".encode() + extra + b"\r\n"
    return head + body


class FakeStream(httpcore.AsyncNetworkStream):
    def __init__(self, reply: bytes, log: "FakeBackend") -> None:
        self._reply = reply
        self._log = log
        self.written = b""

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        data, self._reply = self._reply[:max_bytes], self._reply[max_bytes:]
        return data

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.written += buffer

    async def aclose(self) -> None:
        return None

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self._log.tls_hosts.append(server_hostname or "")
        return self

    def get_extra_info(self, info: str) -> object:
        return None


class FakeBackend(httpcore.AsyncNetworkBackend):
    """Records what would have been dialled; answers every connection with one fixed reply."""

    def __init__(self, reply: bytes = http_reply(), fail_first: int = 0) -> None:
        self.reply = reply
        self.connects: list[tuple[str, int]] = []
        self.tls_hosts: list[str] = []
        self._fail_first = fail_first

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object = None,
    ) -> httpcore.AsyncNetworkStream:
        self.connects.append((host, port))
        if self._fail_first > 0:
            self._fail_first -= 1
            raise httpcore.ConnectError("down")
        return FakeStream(self.reply, self)

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: object = None
    ) -> httpcore.AsyncNetworkStream:
        raise AssertionError("never expected")

    async def sleep(self, seconds: float) -> None:
        return None


def resolver(*addresses: str):
    async def resolve(host: str) -> Sequence[str]:
        assert host == HOST
        return list(addresses)

    return resolve


def client(backend: FakeBackend, *addresses: str, **kw: object) -> httpx.AsyncClient:
    transport = GuardedTransport(resolver(*addresses), backend=backend, **kw)  # type: ignore[arg-type]
    return httpx.AsyncClient(transport=transport, trust_env=False, follow_redirects=False)


class TestGuardedTransport:
    async def test_a_public_answer_connects_to_the_checked_ip_with_the_name_as_sni(self):
        backend = FakeBackend(http_reply(body=b'{"ok": true}'))
        async with client(backend, PUBLIC) as http:
            response = await http.get(f"https://{HOST}/api/courses")
        assert response.json() == {"ok": True}
        assert backend.connects == [(PUBLIC, 443)]  # the IP, not the name: no second lookup
        assert backend.tls_hosts == [HOST]  # certificate is still checked against the name

    @pytest.mark.parametrize(
        "private",
        [
            "10.0.0.5",
            "127.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ],
    )
    async def test_a_private_answer_is_refused_without_connecting(self, private: str):
        backend = FakeBackend()
        async with client(backend, private) as http:
            with pytest.raises(AddressRefused) as info:
                await http.get(f"https://{HOST}/")
        assert backend.connects == []
        assert private not in str(info.value)

    async def test_a_mixed_public_and_private_answer_refuses_the_host(self):
        backend = FakeBackend()
        async with client(backend, PUBLIC, "10.0.0.5") as http:
            with pytest.raises(AddressRefused):
                await http.get(f"https://{HOST}/")
        assert backend.connects == []

    async def test_a_private_address_is_refused_even_when_listed_after_a_public_one(self):
        backend = FakeBackend()
        async with client(backend, "2606:4700:4700::1111", PUBLIC, "100.64.0.1") as http:
            with pytest.raises(AddressRefused):
                await http.get(f"https://{HOST}/")
        assert backend.connects == []

    async def test_every_new_connection_is_resolved_and_checked_again(self):
        # DNS rebinding: public at first, private on the next connect. The second must fail.
        answers = [[PUBLIC], ["10.0.0.5"]]

        async def flipping(host: str) -> Sequence[str]:
            return answers.pop(0)

        backend = FakeBackend(http_reply(extra=b"Connection: close\r\n"))
        transport = GuardedTransport(flipping, backend=backend)
        async with httpx.AsyncClient(transport=transport, trust_env=False) as http:
            assert (await http.get(f"https://{HOST}/")).status_code == 200
            with pytest.raises(AddressRefused):
                await http.get(f"https://{HOST}/")
        assert backend.connects == [(PUBLIC, 443)]

    async def test_plain_http_is_refused(self):
        backend = FakeBackend()
        async with client(backend, PUBLIC) as http:
            with pytest.raises(httpx.UnsupportedProtocol):
                await http.get(f"http://{HOST}/")
        assert backend.connects == []

    async def test_a_literal_ip_in_the_url_is_refused(self):
        backend = FakeBackend()
        async with client(backend, PUBLIC) as http:
            with pytest.raises(AddressRefused):
                await http.get("https://93.184.216.34/")
        assert backend.connects == []

    async def test_a_name_that_does_not_resolve_is_a_plain_connect_error(self):
        async def failing(host: str) -> Sequence[str]:
            raise OSError("nxdomain")

        transport = GuardedTransport(failing, backend=FakeBackend())
        async with httpx.AsyncClient(transport=transport) as http:
            with pytest.raises(httpx.ConnectError) as info:
                await http.get(f"https://{HOST}/")
        assert not isinstance(info.value, AddressRefused)

    async def test_the_next_checked_address_is_tried_when_one_does_not_connect(self):
        backend = FakeBackend(fail_first=1)
        async with client(backend, PUBLIC, "93.184.216.35") as http:
            assert (await http.get(f"https://{HOST}/")).status_code == 200
        assert backend.connects == [(PUBLIC, 443), ("93.184.216.35", 443)]

    @pytest.mark.parametrize("status", [301, 302, 307, 308])
    async def test_a_redirect_is_not_followed_and_is_an_error(self, status: int):
        backend = FakeBackend(http_reply(status, b"", b"Location: https://169.254.169.254/\r\n"))
        async with client(backend, PUBLIC) as http:
            with pytest.raises(RedirectRefused):
                await http.get(f"https://{HOST}/")
        assert backend.connects == [(PUBLIC, 443)]  # never a second hop

    async def test_a_response_over_the_cap_is_refused(self):
        backend = FakeBackend(http_reply(body=b"x" * 100))
        async with client(backend, PUBLIC, max_response_bytes=50) as http:
            with pytest.raises(ResponseTooLarge):
                await http.get(f"https://{HOST}/")

    async def test_a_response_at_the_cap_is_fine(self):
        backend = FakeBackend(http_reply(body=b"x" * 50))
        async with client(backend, PUBLIC, max_response_bytes=50) as http:
            assert len((await http.get(f"https://{HOST}/")).content) == 50

    async def test_the_request_body_and_headers_reach_the_socket(self):
        backend = FakeBackend()
        streams: list[FakeStream] = []
        original = backend.connect_tcp

        async def spy(*args: object, **kwargs: object) -> httpcore.AsyncNetworkStream:
            stream = await original(*args, **kwargs)  # type: ignore[arg-type]
            streams.append(stream)  # type: ignore[arg-type]
            return stream

        backend.connect_tcp = spy  # type: ignore[method-assign]
        async with client(backend, PUBLIC) as http:
            await http.post(f"https://{HOST}/api", json={"a": 1}, headers={"X-Api-Key": "k"})
        sent = streams[0].written
        assert sent.startswith(b"POST /api HTTP/1.1")
        assert b"x-api-key: k" in sent.lower()
        assert sent.endswith(b'{"a":1}') or sent.endswith(b'{"a": 1}')


class TestBackendRefusals:
    async def test_unix_sockets_are_refused(self):
        with pytest.raises(httpcore.ConnectError):
            await GuardedBackend().connect_unix_socket("/var/run/docker.sock")


class TestTransportFor:
    def test_a_trusted_instance_gets_the_default_transport(self):
        assert transport_for(Admission("https://studylife.internal", guarded=False)) is None

    def test_a_user_named_instance_gets_the_guarded_one(self):
        assert isinstance(
            transport_for(Admission("https://study.someuni.edu", guarded=True)), GuardedTransport
        )
