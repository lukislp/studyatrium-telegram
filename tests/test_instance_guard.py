"""The pure SSRF policy: origin syntax, the address table and the trusted/user-named split."""

import pytest

from studylife_telegram.instance_guard import (
    Admission,
    InstanceAccess,
    InstanceRefused,
    Refusal,
    are_public_addresses,
    is_public_address,
    parse_origin,
)


class TestParseOriginAccepts:
    @pytest.mark.parametrize(
        ("text", "canonical"),
        [
            ("https://study.someuni.edu", "https://study.someuni.edu"),
            ("https://study.someuni.edu/", "https://study.someuni.edu"),
            ("  HTTPS://Study.SomeUni.EDU  ", "https://study.someuni.edu"),
            ("https://study.someuni.edu.", "https://study.someuni.edu"),
            ("https://study.someuni.edu:443", "https://study.someuni.edu"),
            ("https://xn--bcher-kva.example-shop.de", "https://xn--bcher-kva.example-shop.de"),
            ("https://notinternal.com", "https://notinternal.com"),
            ("https://a-b.c1.io", "https://a-b.c1.io"),
        ],
    )
    def test_canonicalises_to_https_host(self, text: str, canonical: str) -> None:
        assert parse_origin(text).url == canonical


class TestParseOriginRefuses:
    @pytest.mark.parametrize(
        ("text", "reason"),
        [
            ("", Refusal.SYNTAX),
            ("   ", Refusal.SYNTAX),
            ("study.someuni.edu", Refusal.NOT_HTTPS),
            ("http://study.someuni.edu", Refusal.NOT_HTTPS),
            ("ftp://study.someuni.edu", Refusal.NOT_HTTPS),
            ("//study.someuni.edu", Refusal.NOT_HTTPS),
            ("https://evil@10.0.0.1", Refusal.USER_INFO),
            ("https://user:pw@study.someuni.edu", Refusal.USER_INFO),
            ("https://study.someuni.edu@evil.example.org", Refusal.USER_INFO),
            ("https://study.someuni.edu/path", Refusal.PATH),
            ("https://study.someuni.edu/a/", Refusal.PATH),
            ("https://study.someuni.edu//", Refusal.PATH),
            ("https://study.someuni.edu?x=1", Refusal.PATH),
            ("https://study.someuni.edu/?x", Refusal.PATH),
            ("https://study.someuni.edu#frag", Refusal.PATH),
            ("https://study.someuni.edu:8443", Refusal.PORT),
            ("https://study.someuni.edu:", Refusal.PORT),
            ("https://study.someuni.edu:0443", Refusal.PORT),
            ("https://study.someuni.edu:80", Refusal.PORT),
            ("https://study.someuni.edu:abc", Refusal.PORT),
            ("https://127.0.0.1", Refusal.IP_LITERAL),
            ("https://10.0.0.1:443", Refusal.IP_LITERAL),
            ("https://169.254.169.254", Refusal.IP_LITERAL),
            ("https://[::1]", Refusal.IP_LITERAL),
            ("https://[2001:db8::1]:443", Refusal.IP_LITERAL),
            ("https://::1", Refusal.IP_LITERAL),
            ("https://127.1", Refusal.IP_LITERAL),
            ("https://0x7f.1", Refusal.IP_LITERAL),
            ("https://a.b.0x7f000001", Refusal.IP_LITERAL),
            ("https://example.123", Refusal.IP_LITERAL),
            ("https://2130706433", Refusal.SYNTAX),
            ("https://localhost", Refusal.SYNTAX),
            ("https://studylife", Refusal.SYNTAX),
            ("https://localhost.localdomain.x-.com", Refusal.SYNTAX),
            ("https://-a.example-shop.de", Refusal.SYNTAX),
            ("https://a..example-shop.de", Refusal.SYNTAX),
            ("https://under_score.example-shop.de", Refusal.SYNTAX),
            ("https://b\u00fccher.example-shop.de", Refusal.SYNTAX),
            ("https://a.example-shop.de\\@evil.org", Refusal.SYNTAX),
            ("https://a b.de", Refusal.SYNTAX),
            ("https://a.example-shop.de\t.evil.org", Refusal.SYNTAX),
            ("https://" + "a" * 64 + ".com", Refusal.SYNTAX),
            ("https://" + "a." * 130 + "com", Refusal.SYNTAX),
            ("https://x.localhost", Refusal.RESERVED_NAME),
            ("https://nas.local", Refusal.RESERVED_NAME),
            ("https://studylife.internal", Refusal.RESERVED_NAME),
            ("https://router.home.arpa", Refusal.RESERVED_NAME),
            ("https://box.lan", Refusal.RESERVED_NAME),
            ("https://studylife.default.svc", Refusal.RESERVED_NAME),
            ("https://studylife.default.svc.cluster.local", Refusal.RESERVED_NAME),
            ("https://a.invalid", Refusal.RESERVED_NAME),
            ("https://a.test", Refusal.RESERVED_NAME),
            ("https://studylife.example", Refusal.RESERVED_NAME),
            ("https://abc.onion", Refusal.RESERVED_NAME),
            ("https://LOCALHOST.", Refusal.SYNTAX),
        ],
    )
    def test_refuses(self, text: str, reason: Refusal) -> None:
        with pytest.raises(InstanceRefused) as info:
            parse_origin(text)
        assert info.value.reason is reason

    def test_overlong_input_is_refused_before_anything_else(self) -> None:
        with pytest.raises(InstanceRefused):
            parse_origin("https://a.example-shop.de/" + "x" * 2000)

    def test_the_refusal_message_is_the_reason_code_only(self) -> None:
        with pytest.raises(InstanceRefused) as info:
            parse_origin("https://secret-internal-name.corp.internal")
        assert str(info.value) == "reserved_name"


class TestAddressTable:
    @pytest.mark.parametrize(
        "address",
        [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.169.254",
            "169.254.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "192.0.0.8",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fe80::1%eth0",
            "ff02::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a00:1",
            "64:ff9b::7f00:1",
            "2002:0a00:0001::",
            "2002:7f00:1::1",
            "2001:0:0a00:1::1",  # Teredo, private server v4 (10.0.0.1)
            "2001:0:5db8:d823:0:0:f5ff:fffe",  # Teredo: public server, client inverted is 10.0.0.1
            "2001:db8::1",
            "2001:2::1",
            "3fff::1",
            "5f00::1",
            "2001:10::1",
            "not an address",
            "",
        ],
    )
    def test_refused(self, address: str) -> None:
        assert is_public_address(address) is False

    @pytest.mark.parametrize(
        "address",
        [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "169.253.1.1",
            "223.255.255.255",
            "::ffff:93.184.216.34",
            "2606:4700:4700::1111",
            "2a00:1450:4001:81b::200e",
            "64:ff9b::5db8:d822",
            "2002:5db8:d822::1",
            "2001:0:5db8:d822:0:0:a247:27dd",  # Teredo, server and (inverted) client both public
        ],
    )
    def test_accepted(self, address: str) -> None:
        assert is_public_address(address) is True

    def test_one_private_answer_refuses_the_whole_host(self) -> None:
        assert are_public_addresses(["93.184.216.34", "2606:4700:4700::1111"]) is True
        assert are_public_addresses(["93.184.216.34", "10.0.0.1"]) is False
        assert are_public_addresses(["2606:4700:4700::1111", "::1"]) is False

    def test_no_answer_is_not_public(self) -> None:
        assert are_public_addresses([]) is False


class TestInstanceAccess:
    TRUSTED = "https://studylife.default.svc.cluster.local"

    def access(self, allow_any: bool) -> InstanceAccess:
        return InstanceAccess(frozenset({self.TRUSTED + "/"}), allow_any)

    @pytest.mark.parametrize("allow_any", [False, True])
    def test_a_configured_internal_instance_is_trusted_and_unguarded(self, allow_any: bool) -> None:
        assert self.access(allow_any).admit(self.TRUSTED) == Admission(self.TRUSTED, guarded=False)
        assert self.access(allow_any).admit(self.TRUSTED + "/").guarded is False

    def test_a_user_named_instance_needs_allow_any_and_is_then_guarded(self) -> None:
        with pytest.raises(InstanceRefused) as info:
            self.access(False).admit("https://study.someuni.edu")
        assert info.value.reason is Refusal.NOT_ALLOWED
        admitted = self.access(True).admit("https://Study.SomeUni.edu/")
        assert admitted == Admission("https://study.someuni.edu", guarded=True)

    @pytest.mark.parametrize(
        "url",
        [
            "https://127.0.0.1",
            "https://localhost",
            "https://studylife.default.svc",
            "https://evil@study.someuni.edu",
            "https://study.someuni.edu/x",
        ],
    )
    def test_allow_any_still_applies_the_strict_origin_rules(self, url: str) -> None:
        with pytest.raises(InstanceRefused):
            self.access(True).admit(url)

    @pytest.mark.parametrize("allow_any", [False, True])
    def test_plain_http_is_never_admitted_even_when_configured(self, allow_any: bool) -> None:
        access = InstanceAccess(frozenset({"http://studylife.example"}), allow_any)
        with pytest.raises(InstanceRefused) as info:
            access.admit("http://studylife.example")
        assert info.value.reason is Refusal.NOT_HTTPS
