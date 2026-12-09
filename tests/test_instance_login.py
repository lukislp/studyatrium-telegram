"""The guard through the real /login and command paths: what a chat user can and cannot reach."""

from collections.abc import AsyncIterator, Sequence
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import httpx
import pytest
from cryptography.fernet import Fernet

from studylife_telegram import main
from studylife_telegram.commands import ParsedCommand, RunTracker
from studylife_telegram.config import Settings
from studylife_telegram.guarded_http import GuardedTransport
from studylife_telegram.instance_guard import InstanceAccess
from studylife_telegram.linking import (
    INSTANCE_REFUSED_TEXT,
    LinkError,
    exchange_assertion,
)
from studylife_telegram.store import LinkStore

INTERNAL = "https://studylife.default.svc.cluster.local"
EXTRA = "https://studylife.corp.internal"


def settings(allow_any: bool) -> Settings:
    return Settings(
        telegram_bot_token="t",
        telegram_webhook_secret="w",
        telegram_allow_any_chat=True,
        studylife_base_url=INTERNAL,
        studylife_extra_instances=EXTRA,
        studylife_allow_any_instance=allow_any,
        link_encryption_key=Fernet.generate_key().decode(),
        public_base_url="https://bot.example-shop.de",
    )


@pytest.fixture
async def store(tmp_path) -> AsyncIterator[LinkStore]:
    store = LinkStore(str(tmp_path / "links.db"), Fernet.generate_key().decode())
    await store.open()
    yield store
    await store.close()


class TestLoginStart:
    @pytest.mark.parametrize(
        "target",
        [
            "https://127.0.0.1",
            "https://localhost",
            "https://10.0.0.5",
            "https://169.254.169.254",
            "https://[::1]",
            "https://evil@10.0.0.1",
            "https://studylife.example-shop.de/path?x",
            "https://studylife.default.svc",
            "https://nas.local",
            "https://study.someuni.edu:8443",
            "https://2130706433",
            "https://0x7f.1",
        ],
    )
    async def test_allow_any_still_refuses_internal_targets(self, store, target: str):
        reply = await main._start_login(store, settings(allow_any=True), 1, target)
        assert reply.startswith(INSTANCE_REFUSED_TEXT)
        assert target not in reply
        assert INTERNAL not in reply  # the default instance may be a cluster-internal name
        assert await store.take_pending("anything") is None

    async def test_allow_any_admits_a_public_name_and_stores_the_canonical_origin(self, store):
        reply = await main._start_login(store, settings(True), 1, "https://Study.SomeUni.edu/")
        assert "https://study.someuni.edu/connect/client/" in reply
        assert "Open this in your browser" in reply

    async def test_without_allow_any_a_public_name_is_refused(self, store):
        reply = await main._start_login(store, settings(False), 1, "https://study.someuni.edu")
        assert reply.startswith(INSTANCE_REFUSED_TEXT)

    @pytest.mark.parametrize("allow_any", [False, True])
    @pytest.mark.parametrize("argument", ["", INTERNAL, EXTRA + "/"])
    async def test_configured_internal_instances_keep_working(
        self, store, allow_any: bool, argument: str
    ):
        reply = await main._start_login(store, settings(allow_any), 1, argument)
        assert "Open this in your browser" in reply
        assert (argument.rstrip("/") or INTERNAL) in reply

    async def test_the_refusal_text_is_generic(self):
        assert "10." not in INSTANCE_REFUSED_TEXT
        assert "resolve" not in INSTANCE_REFUSED_TEXT.lower()


class TestAssertionExchange:
    async def test_a_refused_instance_never_reaches_the_network(self):
        access = InstanceAccess(frozenset({INTERNAL}), allow_any=True)
        with pytest.raises(LinkError) as info:
            await exchange_assertion("https://10.0.0.5", "c", "a", "v", access)
        assert str(info.value) == INSTANCE_REFUSED_TEXT

    async def test_a_private_resolution_is_refused_at_connect_time(self, monkeypatch):
        def private_transport(admission):
            async def resolve(host: str) -> Sequence[str]:
                return ["10.0.0.5"]

            return GuardedTransport(resolve)

        monkeypatch.setattr("studylife_telegram.linking.transport_for", private_transport)
        access = InstanceAccess(frozenset({INTERNAL}), allow_any=True)
        with pytest.raises(LinkError) as info:
            await exchange_assertion("https://study.someuni.edu", "c", "a", "v", access)
        assert "10.0.0.5" not in str(info.value)

    async def test_a_trusted_instance_uses_the_plain_client(self, monkeypatch):
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(200, json={"apiKey": "k", "userId": 7})

        real = httpx.AsyncClient

        def patched(**kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            return real(**kwargs)

        monkeypatch.setattr("studylife_telegram.linking.httpx.AsyncClient", patched)
        access = InstanceAccess(frozenset({INTERNAL}), allow_any=False)
        key, user = await exchange_assertion(INTERNAL + "/", "c", "a", "v", access)
        assert (key, user) == ("k", "7")
        assert seen == [INTERNAL + "/api/auth/assertion-exchange"]


class TestStoredLinks:
    def _app(self, store: LinkStore) -> SimpleNamespace:
        state = SimpleNamespace(store=store, runs=RunTracker(), tz=ZoneInfo("UTC"))
        return SimpleNamespace(state=state)

    async def test_a_stored_link_outside_the_config_is_refused_when_allow_any_is_off(
        self, store, monkeypatch
    ):
        monkeypatch.setattr(main, "get_settings", lambda: settings(False))
        await store.link(1, "key", "https://study.someuni.edu", "7")
        reply = await main._run_command(self._app(store), ParsedCommand("status", ""), 1)
        assert reply == INSTANCE_REFUSED_TEXT
        assert await store.get(1) is not None  # the link is kept, not silently dropped

    async def test_a_stored_link_that_now_resolves_privately_is_refused(self, store, monkeypatch):
        monkeypatch.setattr(main, "get_settings", lambda: settings(True))

        def private_transport(admission):
            async def resolve(host: str) -> Sequence[str]:
                return ["10.0.0.5"]

            return GuardedTransport(resolve)

        monkeypatch.setattr(main, "transport_for", private_transport)
        await store.link(1, "key", "https://study.someuni.edu", "7")
        reply = await main._run_command(self._app(store), ParsedCommand("status", ""), 1)
        assert reply == INSTANCE_REFUSED_TEXT

    async def test_a_stored_configured_internal_link_still_works(self, store, monkeypatch):
        monkeypatch.setattr(main, "get_settings", lambda: settings(False))
        await store.link(1, "key", EXTRA, "7")
        client = main._client(await store.get(1))
        async with client:
            assert str(client._http.base_url).rstrip("/") == EXTRA
            assert not isinstance(client._http._transport, GuardedTransport)

    async def test_a_stored_user_named_link_gets_the_guarded_transport(self, store, monkeypatch):
        monkeypatch.setattr(main, "get_settings", lambda: settings(True))
        await store.link(1, "key", "https://study.someuni.edu", "7")
        async with main._client(await store.get(1)) as client:
            assert isinstance(client._http._transport, GuardedTransport)
