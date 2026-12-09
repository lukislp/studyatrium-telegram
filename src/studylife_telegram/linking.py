"""Connecting one Telegram chat to one StudyAtrium account.

Same wire shape as studylife-cli's generic dynamic-client flow, with its RFC 8252 loopback
redirect replaced by this bot's own public callback - which is what makes it usable from a phone,
with nothing installed. It replaces a local helper that produced one account-wide key.
StudyLife needs no change for it: ConsentRedirectPolicy routes dynamically registered clients
past the hardcoded per-audience allow-list and matches them against their own registered
AllowedRedirectUris instead, and any absolute https URL may be registered there.

What protects the flow, given that the callback is on the public internet:

- The PKCE verifier never leaves this process. /api/auth/assertion-exchange is anonymous and the
  assertion is its only credential, but the exchange also requires the verifier - so intercepting
  the browser redirect alone redeems nothing.
- The state is single-use, expires in ten minutes and is the ONLY thing binding a callback to a
  chat. Without that binding, anyone who reached the callback could attach their own account to
  somebody else's chat, or attach an account they control to a chat they do not.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from urllib.parse import urlencode

import httpx

from .guarded_http import transport_for
from .instance_guard import InstanceAccess, InstanceRefused, normalise_instance

# Generous on purpose: the exchange happens once per login and a slow instance should not
# turn into "that approval is no longer valid", which is what the user would read next.
EXCHANGE_TIMEOUT_SECONDS = 30.0


# Shown in the chat when an instance is refused. Generic on purpose: which rule fired, or where a
# name resolved to, would let a chat user probe the pod's network through the error text.
INSTANCE_REFUSED_TEXT = "This bot cannot connect to that StudyAtrium address."


class LinkError(Exception):
    """Something the user can act on - the text goes straight into the chat."""


def new_pkce_pair() -> tuple[str, str]:
    """(verifier, challenge): 43 unreserved characters and the unpadded base64url SHA-256 of
    them, exactly the S256 shape StudyLife's connect endpoint validates."""
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def new_state() -> str:
    return secrets.token_urlsafe(32)


def instance_allowed(url: str, allowed: frozenset[str], allow_any: bool) -> bool:
    """Whether the bot may talk to this StudyAtrium instance.

    Not a formality. Without it, `/login https://attacker.example` would make the bot fetch and
    post to whatever host a stranger names - an open request forwarder sitting inside the
    cluster network. `allow_any` exists for a future public deployment where users bring their
    own instances; it is off by default. When it is on, only a strictly parsed public https
    origin passes (instance_guard) and every connection to it is checked again at connect time
    (guarded_http). Instances in `allowed` are operator config and are trusted as they are.
    """
    try:
        InstanceAccess(allowed, allow_any).admit(url)
    except InstanceRefused:
        return False
    return True


def build_connect_url(
    instance_url: str, client_id: str, redirect_uri: str, state: str, challenge: str
) -> str:
    query = urlencode(
        {
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    return f"{normalise_instance(instance_url)}/connect/client/{client_id}?{query}"


def callback_url(public_base_url: str) -> str:
    """The one redirect URI that has to be registered on the OAuth client, exactly as spelled
    here - the server matches it character for character."""
    return f"{normalise_instance(public_base_url)}/connect/callback"


async def exchange_assertion(
    instance_url: str,
    client_id: str,
    assertion: str,
    code_verifier: str,
    access: InstanceAccess,
) -> tuple[str, str | None]:
    """Redeems the single-use assertion for a freshly rotated API key.

    Returns (api_key, studylife_user_id). Every failure is a LinkError with wording the user can
    act on: a 401 here almost always means the assertion was already used or has expired, which
    is a "try /login again" situation rather than a bug.

    The instance is admitted again here, not just when /login started: the pending link was
    stored minutes ago and a user-named host may resolve differently by now, which the guarded
    transport re-checks on this very connection.
    """
    try:
        admission = access.admit(instance_url)
    except InstanceRefused as exc:
        raise LinkError(INSTANCE_REFUSED_TEXT) from exc
    transport = transport_for(admission)
    async with httpx.AsyncClient(
        timeout=EXCHANGE_TIMEOUT_SECONDS,
        transport=transport,
        trust_env=transport is None,
        follow_redirects=False,
    ) as http:
        try:
            response = await http.post(
                f"{admission.url}/api/auth/assertion-exchange",
                json={
                    "clientId": client_id,
                    "assertion": assertion,
                    "codeVerifier": code_verifier,
                },
            )
        except httpx.HTTPError as exc:
            raise LinkError("Could not reach StudyAtrium to finish connecting.") from exc
    if response.status_code == 401:
        raise LinkError("That approval is no longer valid. Send /login and try again.")
    if response.status_code >= 400:
        raise LinkError(f"StudyAtrium refused the connection ({response.status_code}).")
    payload = response.json()
    api_key = payload.get("apiKey")
    if not api_key:
        raise LinkError("StudyAtrium returned no API key.")
    user_id = payload.get("userId")
    return str(api_key), None if user_id is None else str(user_id)


def is_private_chat(chat: object) -> bool:
    """Only one-to-one chats may connect an account.

    A group's chat id belongs to every member, including anyone added later, so an account
    linked there would be drivable by all of them. Telegram offers no per-member scoping of a
    chat, and binding to the sender instead would put one person's study times and course names
    in front of the whole group on every reply.
    """
    return isinstance(chat, dict) and chat.get("type") == "private"
