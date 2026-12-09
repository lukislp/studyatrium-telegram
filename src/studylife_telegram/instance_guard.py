"""Which StudyAtrium instances this bot may talk to - the pure policy, no network.

`/login <url>` lets a chat user name the host the bot will POST an assertion to and later call
with an API key. With STUDYLIFE_ALLOW_ANY_INSTANCE that host is whatever a stranger typed, which
turns the bot into a request forwarder with the pod's network position (loopback, the cluster,
the cloud metadata address). The defence has two halves and this module is the first:

1. Origin syntax (`parse_origin`): only a plain `https://name` is accepted. Anything that lets the
   URL mean something other than the host it appears to name is refused outright - userinfo,
   paths, queries, IP literals in any notation, single-label and reserved names.
2. Address table (`is_public_address`): which resolved addresses a user-named host may have. The
   check itself has to run at connect time against the address that is actually dialled, which
   is the job of `guarded_http`; it depends on this module, never the other way round.

Instances the operator configured (STUDYLIFE_BASE_URL, STUDYLIFE_EXTRA_INSTANCES) are trusted
operator config: `InstanceAccess` is the single place that tells them apart from user-named ones,
so nothing else needs to know the difference. Ported from lukislp/voice-bridge
(internal/core/address.go), with the port policy simplified (see PORT).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import StrEnum

# Only the default HTTPS port. Every non-default port of a user-named host is another service on
# the same machine (an admin panel, a database with a TLS front) and no real StudyAtrium
# self-hoster needs one in public mode: an operator who does can list that instance in
# STUDYLIFE_EXTRA_INSTANCES, which is trusted and unrestricted.
PORT = 443

MAX_INPUT_LENGTH = 1024
_MAX_LABEL_LENGTH = 63
_MAX_HOST_LENGTH = 253

# Names that never denote a public server. Matched as the whole name or as a dot-separated
# suffix, so "app.internal" and "a.b.svc" are refused and "notinternal.com" is not.
_RESERVED_SUFFIXES = (
    "localhost",
    "local",  # also covers *.cluster.local
    "internal",
    "lan",
    "home.arpa",
    "svc",
    "test",
    "example",
    "invalid",
    "onion",
    "alt",
)

_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


class Refusal(StrEnum):
    """Why an instance was refused. Internal: the chat only ever sees a generic sentence."""

    NOT_ALLOWED = "not_allowed"
    NOT_HTTPS = "not_https"
    SYNTAX = "syntax"
    USER_INFO = "user_info"
    PATH = "path"
    PORT = "port"
    IP_LITERAL = "ip_literal"
    RESERVED_NAME = "reserved_name"
    NOT_PUBLIC = "not_public"


class InstanceRefused(Exception):
    """An instance the bot must not talk to. The message is the reason code only - never the
    input, never a resolved address - so it is safe to log."""

    def __init__(self, reason: Refusal) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True)
class Origin:
    """A validated user-named instance: lower-case host name, always https, port 443."""

    host: str

    @property
    def url(self) -> str:
        return f"https://{self.host}"


def normalise_instance(url: str) -> str:
    return url.strip().rstrip("/")


def parse_origin(text: str) -> Origin:
    """Strict origin parsing for a user-named instance, or InstanceRefused.

    Hand-rolled on purpose instead of urlsplit: urlsplit is forgiving (it strips whitespace and
    some control characters, accepts backslashes) and every forgiveness is a way for the URL
    this check sees to differ from the one an HTTP client later connects to.
    """
    value = text.strip()
    if not value or len(value) > MAX_INPUT_LENGTH:
        raise InstanceRefused(Refusal.SYNTAX)
    if not value.isascii() or not value.isprintable() or " " in value or "\\" in value:
        raise InstanceRefused(Refusal.SYNTAX)
    if value[:8].lower() != "https://":
        raise InstanceRefused(Refusal.NOT_HTTPS)
    rest = value[8:]
    authority, slash, tail = _split_authority(rest)
    if "?" in rest or "#" in rest or (slash and tail):
        raise InstanceRefused(Refusal.PATH)
    if "@" in authority:
        raise InstanceRefused(Refusal.USER_INFO)
    return Origin(host=_check_host(_split_host(authority)))


def _split_authority(rest: str) -> tuple[str, str, str]:
    """(authority, "/" or "", whatever follows the slash). `?` and `#` end the authority too, so
    "https://a.example?x" does not hide its query inside the host."""
    end = len(rest)
    for marker in "/?#":
        index = rest.find(marker)
        if index != -1:
            end = min(end, index)
    authority, remainder = rest[:end], rest[end:]
    if remainder.startswith("/"):
        return authority, "/", remainder[1:]
    return authority, "", remainder


def _split_host(authority: str) -> str:
    if authority.startswith("[") or authority.count(":") > 1:
        raise InstanceRefused(Refusal.IP_LITERAL)
    host, colon, port = authority.partition(":")
    if colon and port != str(PORT):  # also refuses "" (trailing colon) and "0443"
        raise InstanceRefused(Refusal.PORT)
    return host


def _check_host(host: str) -> str:
    name = host.lower().removesuffix(".")
    if not name or len(name) > _MAX_HOST_LENGTH:
        raise InstanceRefused(Refusal.SYNTAX)
    if _is_ip_literal(name):
        raise InstanceRefused(Refusal.IP_LITERAL)
    labels = name.split(".")
    if len(labels) < 2:
        raise InstanceRefused(Refusal.SYNTAX)
    for label in labels:
        if not label or len(label) > _MAX_LABEL_LENGTH or label[0] == "-" or label[-1] == "-":
            raise InstanceRefused(Refusal.SYNTAX)
        if not set(label) <= _LABEL_CHARS:
            raise InstanceRefused(Refusal.SYNTAX)
    # A top-level label of digits only is no name: it is how "127.1" or "0x7f.1" would sneak an
    # address past the literal check above, since resolvers (inet_aton) read them as addresses.
    tld = labels[-1]
    if tld.isdigit() or tld.startswith("0x"):
        raise InstanceRefused(Refusal.IP_LITERAL)
    if any(name == s or name.endswith("." + s) for s in _RESERVED_SUFFIXES):
        raise InstanceRefused(Refusal.RESERVED_NAME)
    return name


def _is_ip_literal(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


_REFUSED_V4 = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",  # "this network", unspecified
        "10.0.0.0/8",  # private (RFC 1918)
        "100.64.0.0/10",  # shared address space (RFC 6598)
        "127.0.0.0/8",  # loopback
        "169.254.0.0/16",  # link-local, cloud instance metadata
        "172.16.0.0/12",  # private (RFC 1918)
        "192.0.0.0/24",  # IETF protocol assignments
        "192.0.2.0/24",  # documentation (TEST-NET-1)
        "192.88.99.0/24",  # 6to4 relay anycast (deprecated)
        "192.168.0.0/16",  # private (RFC 1918)
        "198.18.0.0/15",  # benchmarking
        "198.51.100.0/24",  # documentation (TEST-NET-2)
        "203.0.113.0/24",  # documentation (TEST-NET-3)
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved, includes the limited broadcast address
    )
)
_GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SIX_TO_FOUR = ipaddress.ip_network("2002::/16")
_TEREDO = ipaddress.ip_network("2001::/32")
_REFUSED_V6 = tuple(
    ipaddress.ip_network(n)
    for n in (
        "2001:2::/48",  # benchmarking
        "2001:10::/28",  # ORCHID (deprecated)
        "2001:20::/28",  # ORCHIDv2
        "2001:db8::/32",  # documentation
        "3fff::/20",  # documentation (RFC 9637)
        "5f00::/16",  # SRv6 SIDs
    )
)


def is_public_address(text: str) -> bool:
    """Whether a resolved address is a public unicast address a server may have.

    Refused: unspecified, loopback, private, shared, link-local (including the metadata
    address), unique-local, multicast, broadcast, documentation and benchmarking ranges, every
    IPv6 address outside 2000::/3 except NAT64, and anything carrying a zone id. An IPv4 address
    embedded in an IPv4-mapped, NAT64, 6to4 or Teredo address is checked as IPv4, so a v6 form
    cannot smuggle a private v4 target past the table. Unparseable text is refused.
    """
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv4Address):
        return _public_v4(address)
    if address.scope_id is not None:
        return False
    return _public_v6(address)


def are_public_addresses(addresses: list[str]) -> bool:
    """One non-public answer refuses the whole host: a name with a public and a private record
    is exactly what a rebinding or split-horizon trick looks like, and the client could pick
    either."""
    return bool(addresses) and all(is_public_address(a) for a in addresses)


def _public_v4(address: ipaddress.IPv4Address) -> bool:
    return not any(address in network for network in _REFUSED_V4)


def _public_v6(address: ipaddress.IPv6Address) -> bool:
    if address.ipv4_mapped is not None:
        return _public_v4(address.ipv4_mapped)
    raw = address.packed
    if address in _NAT64:
        return _public_v4(ipaddress.IPv4Address(raw[12:]))
    if address not in _GLOBAL_UNICAST_V6:
        return False
    if address in _SIX_TO_FOUR:
        return _public_v4(ipaddress.IPv4Address(raw[2:6]))
    if address in _TEREDO:
        # RFC 4380: the server's IPv4 address follows the prefix, the client's is stored with
        # every bit inverted in the last 32 bits. Both must be public.
        client = bytes(b ^ 0xFF for b in raw[12:])
        return _public_v4(ipaddress.IPv4Address(raw[4:8])) and _public_v4(
            ipaddress.IPv4Address(client)
        )
    return not any(address in network for network in _REFUSED_V6)


@dataclass(frozen=True)
class Admission:
    """What the policy decided about one instance: the URL to use (canonical for a user-named
    one) and whether every connection to it must go through the address guard."""

    url: str
    guarded: bool


@dataclass(frozen=True)
class InstanceAccess:
    """The single decision "trusted configured instance or user-named instance".

    `trusted` is operator config and keeps working exactly as before, even if it points at an
    internal address (that is what a cluster-internal StudyAtrium looks like). Anything else is
    only reachable with `allow_any`, and then only as a guarded, strictly parsed origin.
    """

    trusted: frozenset[str]
    allow_any: bool

    def admit(self, url: str) -> Admission:
        """The Admission for `url`, or InstanceRefused. Called both when a login is started and
        on every later use of a stored link, so a link outlives neither a tightened config nor a
        name that has since started to resolve somewhere private (that part is the transport's
        job; this half re-checks the syntax)."""
        candidate = normalise_instance(url)
        if not candidate.lower().startswith("https://"):
            # http would put the API key on the wire in clear text.
            raise InstanceRefused(Refusal.NOT_HTTPS)
        if candidate in {normalise_instance(entry) for entry in self.trusted}:
            return Admission(url=candidate, guarded=False)
        if not self.allow_any:
            raise InstanceRefused(Refusal.NOT_ALLOWED)
        return Admission(url=parse_origin(url).url, guarded=True)
