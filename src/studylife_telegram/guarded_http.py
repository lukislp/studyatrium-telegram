"""The network half of the SSRF guard: an httpx transport that only ever connects to public IPs.

`instance_guard` decides what a public address is; this module enforces it where it cannot be
raced. The check lives inside the connection step: resolve the name, refuse the host if ANY
answer is not public, then dial the checked IP itself. There is no second resolution between
check and use, so DNS rebinding (a name answering "public" to a pre-flight lookup and "10.0.0.5"
to the connect) has nothing to hit, and a private address smuggled in as one record among public
ones refuses the whole host.

Why an httpcore network backend: httpx has no public hook for "connect to this address instead".
Its own transport wraps an `httpcore.AsyncConnectionPool`, and httpcore's `AsyncNetworkBackend`
is the documented, public extension point for how sockets are opened. `GuardedTransport` is the
documented httpx route for using it - an `httpx.AsyncBaseTransport` that hands requests to a
pool built with our backend - so nothing here touches a private httpx attribute. TLS is started
by httpcore on the stream the backend returns, with the host NAME as SNI and certificate name, so
connecting to the IP does not weaken certificate verification.

Also enforced, because the guard is pointless if the client can be steered around it: redirects
are never followed (a 3xx is an error, not a hop to an address nobody checked), no proxy or CA
settings come from the environment, and a response is capped in size. Errors carry no address
and no key.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import ssl
from collections.abc import (
    AsyncIterable,
    AsyncIterator,
    Awaitable,
    Callable,
    Iterable,
    Iterator,
    Sequence,
)
from typing import cast

import httpcore
import httpx

from .instance_guard import Admission, are_public_addresses

Resolver = Callable[[str], Awaitable[Sequence[str]]]

# Generous for a study-data API (the full session list is the biggest answer); small enough
# that a hostile endpoint cannot feed the bot an unbounded body.
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_ADDRESSES = 16


class AddressRefused(httpx.ConnectError):
    """The host resolves somewhere the guard does not allow. Deliberately says nothing more."""


class RedirectRefused(httpx.TransportError):
    """The instance answered with a redirect, which is never followed."""


class ResponseTooLarge(httpx.TransportError):
    """The answer exceeded MAX_RESPONSE_BYTES."""


class _Refused(httpcore.ConnectError):
    """Raised inside the backend; the transport turns it into AddressRefused. A separate type
    because httpcore errors are re-mapped by httpx and would lose their identity otherwise."""


async def system_resolver(host: str) -> Sequence[str]:
    """Every address the system resolver returns for `host`, de-duplicated, in answer order."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


class GuardedBackend(httpcore.AsyncNetworkBackend):
    """Opens TCP connections only to the checked addresses of a host name."""

    def __init__(
        self,
        resolver: Resolver = system_resolver,
        inner: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self._resolver = resolver
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 - the httpcore interface we implement
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        addresses = await self._checked_addresses(host)
        error: Exception = _Refused("no address")
        for address in addresses[:_MAX_ADDRESSES]:
            try:
                return await self._inner.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                error = exc
        raise error

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,  # noqa: ASYNC109 - the httpcore interface we implement
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise _Refused("unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)

    async def _checked_addresses(self, host: str) -> list[str]:
        if _is_ip_literal(host):
            raise _Refused("ip literal")  # an admitted origin is always a name
        try:
            addresses = list(await self._resolver(host))
        except OSError as exc:
            raise httpcore.ConnectError("name not resolved") from exc
        if not addresses:
            raise httpcore.ConnectError("name not resolved")
        if not are_public_addresses(addresses):
            raise _Refused("address not public")
        return addresses


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


_EXCEPTION_MAP: tuple[tuple[type[Exception], type[httpx.TransportError]], ...] = (
    (httpcore.PoolTimeout, httpx.PoolTimeout),
    (httpcore.ConnectTimeout, httpx.ConnectTimeout),
    (httpcore.ReadTimeout, httpx.ReadTimeout),
    (httpcore.WriteTimeout, httpx.WriteTimeout),
    (httpcore.ConnectError, httpx.ConnectError),
    (httpcore.ReadError, httpx.ReadError),
    (httpcore.WriteError, httpx.WriteError),
    (httpcore.RemoteProtocolError, httpx.RemoteProtocolError),
    (httpcore.UnsupportedProtocol, httpx.UnsupportedProtocol),
)


@contextlib.contextmanager
def _mapped_errors() -> Iterator[None]:
    """httpcore -> httpx exceptions, as httpx's own transport does (that helper is private).
    The message is replaced with a fixed one: httpcore's can name the address."""
    try:
        yield
    except _Refused:
        raise AddressRefused("instance address refused") from None
    except httpcore.TimeoutException as exc:
        raise _mapped(exc) from None
    except httpcore.NetworkError as exc:
        raise _mapped(exc) from None
    except httpcore.ProtocolError as exc:
        raise _mapped(exc) from None
    except httpcore.UnsupportedProtocol as exc:
        raise _mapped(exc) from None


def _mapped(exc: Exception) -> httpx.TransportError:
    for source, target in _EXCEPTION_MAP:
        if isinstance(exc, source):
            return target(f"{target.__name__} while talking to the instance")
    return httpx.TransportError("transport error while talking to the instance")


class _CappedStream(httpx.AsyncByteStream):
    def __init__(self, stream: AsyncIterable[bytes], limit: int) -> None:
        self._stream = stream
        self._limit = limit

    async def __aiter__(self) -> AsyncIterator[bytes]:
        total = 0
        with _mapped_errors():
            async for part in self._stream:
                total += len(part)
                if total > self._limit:
                    raise ResponseTooLarge("instance response too large")
                yield part

    async def aclose(self) -> None:
        close = getattr(self._stream, "aclose", None)
        if close is not None:
            await close()


class GuardedTransport(httpx.AsyncBaseTransport):
    """An httpx transport for user-named instances: guarded connects, no redirects, capped
    answers. One per client; closing the client closes the pool."""

    def __init__(
        self,
        resolver: Resolver = system_resolver,
        *,
        backend: httpcore.AsyncNetworkBackend | None = None,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._max_response_bytes = max_response_bytes
        self._pool = httpcore.AsyncConnectionPool(
            # trust_env=False semantics: system roots only, SSL_CERT_FILE and friends ignored.
            ssl_context=ssl_context or httpx.create_ssl_context(trust_env=False),
            max_connections=10,
            keepalive_expiry=30.0,
            network_backend=GuardedBackend(resolver, backend),
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https":
            # The API key must never travel in clear text, whatever URL a caller builds.
            raise httpx.UnsupportedProtocol("only https is allowed")
        outgoing = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        with _mapped_errors():
            response = await self._pool.handle_async_request(outgoing)
        if 300 <= response.status < 400:
            await response.aclose()
            raise RedirectRefused("instance answered with a redirect")
        return httpx.Response(
            status_code=response.status,
            headers=response.headers,
            # The async pool always hands back an async stream; httpcore types both.
            stream=_CappedStream(
                cast(AsyncIterable[bytes], response.stream), self._max_response_bytes
            ),
            extensions=response.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


def transport_for(admission: Admission) -> httpx.AsyncBaseTransport | None:
    """The one place that picks the plain or the guarded client path. None means "httpx's
    default transport" - used for operator-configured instances, which keep working exactly as
    before; a guarded admission gets a GuardedTransport."""
    return GuardedTransport() if admission.guarded else None
