"""The RPKI authenticator of a geofeed (RFC 9632 section 5), checked offline.

The fixture is the detached signature of RFC 9632 Appendix A, over the one line of the feed.
"""

from __future__ import annotations

import base64

import pytest

from ipcontext.sources import geofeed_sig
from ipcontext.sources.geofeed_sig import check

BASE64 = """\
MIIGQAYJKoZIhvcNAQcCoIIGMTCCBi0CAQMxDTALBglghkgBZQMEAgEwDQYLKoZ
IhvcNAQkQAS+gggRaMIIEVjCCAz6gAwIBAgIUJ605QIPX8rW5m4Zwx3WyuW7hZv
AwDQYJKoZIhvcNAQELBQAwMzExMC8GA1UEAxMoM0FDRTJDRUY0RkIyMUI3RDExR
TNFMTg0RUZDMUUyOTdCMzc3ODY0MjAeFw0yMzA5MjMxNTU1MzhaFw0yNDA3MTkx
NTU1MzhaMDMxMTAvBgNVBAMTKDkxNDY1MkEzQkQ1MUMxNDQyNjAxOTg4ODlGNUM
0NUFCRjA1M0ExODcwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCycT
QrOb/qB2W3i3Ki8PhA/DEWyii2TgGo9pgCwO9lsIRI6Zb/k+aSiWWP9kSczlcQg
tPCVwr62hTQZCIowBN0BL0cK0/5k1imJdi5qdM3nvKswM8CnoR11vB8pQFwruZm
r5xphXRvE+mzuJVLgu2V1upmBXuWloeymudh6WWJ+GDjwPXO3RiXBejBrOFNXha
FLe08y4DPfr/S/tXJOBm7QzQptmbPLYtGfprYu45liFFqqP94UeLpISfXd36AKG
zqTFCcc3EW9l5UFE1MFLlnoEogqtoLoKABt0IkOFGKeC/EgeaBdWLe469ddC9rQ
ft5w6g6cmxG+aYDdIEB34zrAgMBAAGjggFgMIIBXDAdBgNVHQ4EFgQUkUZSo71R
wUQmAZiIn1xFq/BToYcwHwYDVR0jBBgwFoAUOs4s70+yG30R4+GE78Hil7N3hkI
wDgYDVR0PAQH/BAQDAgeAMBgGA1UdIAEB/wQOMAwwCgYIKwYBBQUHDgIwYQYDVR
0fBFowWDBWoFSgUoZQcnN5bmM6Ly9ycGtpLmV4YW1wbGUubmV0L3JlcG9zaXRvc
nkvM0FDRTJDRUY0RkIyMUI3RDExRTNFMTg0RUZDMUUyOTdCMzc3ODY0Mi5jcmww
bAYIKwYBBQUHAQEEYDBeMFwGCCsGAQUFBzAChlByc3luYzovL3Jwa2kuZXhhbXB
sZS5uZXQvcmVwb3NpdG9yeS8zQUNFMkNFRjRGQjIxQjdEMTFFM0UxODRFRkMxRT
I5N0IzNzc4NjQyLmNlcjAfBggrBgEFBQcBBwEB/wQQMA4wDAQCAAEwBgMEAMAAA
jANBgkqhkiG9w0BAQsFAAOCAQEAlxt25FUee0+uCidTH+4p7At3u2ncgHcGTsag
3UcoPjcE/I1JgQJRu9TiM4iNB1C7Lbdd131gMdliL5GQ3P4QfKnfkuPR6S1V8su
q6ZT1KQRyLJx+EPgDN2rb/iji0TOK6RKPNBdGlXVLjth4x/uu1O4V54GLEhDAPQ
C8IUm5intL/Hx1M1x2ptN/+j5HD3XUXd3x13yis6u758nbA7ND40JNhGG5JNGQg
DchL4IQzIhylMNC+bKUiyyMHz3MqoVAklIB86IWUcv72Mekq+i46T/w3RnaGn4x
7RAJctVJWw3e5YMrFnQcuuaGOs0QcoxW7Bi4W7Eg8fK1fd/f6fjZ9zGCAaowggG
mAgEDgBSRRlKjvVHBRCYBmIifXEWr8FOhhzALBglghkgBZQMEAgGgazAaBgkqhk
iG9w0BCQMxDQYLKoZIhvcNAQkQAS8wHAYJKoZIhvcNAQkFMQ8XDTIzMDkyMzE1N
TUzOFowLwYJKoZIhvcNAQkEMSIEICvi8p5S8ckg2wTRhDBQzGijjyqs5T6I+4Vt
BHypfcEWMA0GCSqGSIb3DQEBAQUABIIBAKZND7pKdVdfpB6zaJN89wTt+sXd0io
0WULMc+o6gRJFt3wmKNW2nYPrDbocJ+Q/rDMGxbp4QetJ0MQtn1+AYAS8v5jPDO
4a63U4/mJ2D3wSnQsDP0lUVknqRzfnS66HgHqiOVdHB0U+OnMEJuqHNTLx0dknb
L3zwxyDJTHdo+dMB0U9xdcjwpsPM3xqg57EXj5EIQK5JbardXCjrsysAnEdktUY
oyayGNbbQelANYJcOmuHhSXArR+qqzvNP2MDRqqKEcpd65YW6FSnqlVMIBH2M3P
D2F0p3sdm4IeGAZWaERVB4AXO1PUFDNdhamr4XpIwqIoAig7xiLm7j8qu5Oc=
""".splitlines()
FEED = "192.0.2.0/24,US,WA,Seattle,"


def signed(
    feed: list[str] | None = None, body: list[str] | None = None, head: str = "192.0.2.0/24"
) -> list[str]:
    lines = list(feed if feed is not None else [FEED])
    lines.append(f"# RPKI Signature: {head}")
    lines += [f"# {line}" for line in (body if body is not None else BASE64)]
    lines.append(f"# End Signature: {head}")
    return lines


def test_signed_feed_is_verified() -> None:
    """Everything the standard library can check passes on the RFC's own example, and it still says not verified."""
    result = check(signed(), expected_range="192.0.2.0/24")
    assert result.problems == ()
    assert result.signed
    assert result.structure_ok
    assert result.digest_ok is True
    assert result.key_signature_ok is True
    assert result.resources == ((4, 0xC0000200, 0xC00002FF),)
    assert result.verified is False
    assert result.summary().startswith("signature not verified")
    assert "trust anchor" in result.summary()


def test_unsigned_feed() -> None:
    result = check([FEED, "# just a comment"])
    assert not result.signed
    assert result.summary() == "unsigned"
    assert not result.verified


def test_crlf_and_trailing_blank_lines_do_not_change_the_content() -> None:
    lines = [line + "\r\n" for line in signed([FEED, "", ""])]
    assert check(lines).problems == ()


def test_changed_content_fails_the_digest() -> None:
    result = check(signed([FEED.replace("Seattle", "Portland")]))
    assert result.digest_ok is False
    assert any("messageDigest" in p for p in result.problems)
    assert result.summary().startswith("signature not verified; authenticator invalid")


def test_prefix_outside_the_certificate_is_invalid() -> None:
    result = check(signed([FEED, "198.51.100.0/24,US,WA,Seattle,"]))
    assert any("198.51.100.0/24 is outside" in p for p in result.problems)
    assert any("messageDigest" in p for p in result.problems)  # the digest no longer matches either


def test_bad_header_ranges() -> None:
    assert any("differs" in p for p in check(signed(), expected_range="192.0.2.0/25").problems)
    assert any("outside" in p for p in check(signed(head="198.51.100.0/24")).problems)
    lines = signed()
    lines[-1] = "# End Signature: 192.0.2.0/25"
    assert any("End Signature range" in p for p in check(lines).problems)


def test_flipped_signature_bit_fails_the_key_check() -> None:
    der = bytearray(base64.b64decode("".join(BASE64)))
    der[-5] ^= 1
    text = base64.b64encode(bytes(der)).decode()
    body = [text[i : i + 64] for i in range(0, len(text), 64)]
    result = check(signed(body=body))
    assert result.key_signature_ok is False
    assert any("does not verify" in p for p in result.problems)


def test_block_shape() -> None:
    assert any("End Signature" in p for p in check(signed()[:-1]).problems)
    assert any("after" in p for p in check([*signed(), "10.0.0.0/8,US,,,"]).problems)
    assert any("72" in p for p in check(signed(body=["A" * 73])).problems)
    assert any("72" in p for p in check(signed(body=[])).problems)


@pytest.mark.parametrize("junk", ["!!!!", "AAAA", "MAA=", "MIIB" + "A" * 8])
def test_garbage_is_a_problem_not_an_exception(junk: str) -> None:
    result = check(signed(body=[junk]))
    assert result.problems
    assert not result.structure_ok


def test_truncated_cms_never_raises() -> None:
    der = base64.b64decode("".join(BASE64))
    for cut in range(0, len(der), 37):
        text = base64.b64encode(der[:cut]).decode()
        check(signed(body=[text[i : i + 64] for i in range(0, len(text), 64)]))


def test_inherit_is_refused() -> None:
    """Turn the EE's addressesOrRanges into an `inherit` (NULL) choice: refused."""
    der = base64.b64decode("".join(BASE64))
    old = bytes.fromhex("300e300c04020001300603 0400c00002".replace(" ", ""))
    assert der.count(old) == 1
    text = base64.b64encode(der.replace(old, old[:8] + b"\x05" + old[9:])).decode()
    result = check(signed(body=[text[i : i + 64] for i in range(0, len(text), 64)]))
    assert any("inherit" in p for p in result.problems)


def test_range_header_forms() -> None:
    assert geofeed_sig._range_of("192.0.2.0 - 192.0.2.255") == geofeed_sig._range_of("192.0.2.0/24")
