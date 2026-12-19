"""The RPKI authenticator of a geofeed (RFC 9632 section 5), checked as far as the standard library allows.

A signed feed ends with a block of ``#`` comments holding the base64 of a detached CMS
``SignedData`` (RFC 5652) whose ``certificates`` field carries a one-time-use EE certificate.
:func:`check` finds that block and tests, offline:

* the block's shape: the ``# RPKI Signature:`` and ``# End Signature:`` lines, the same range on
  both, lines of 72 characters or fewer, standard base64 with padding, nothing after it;
* the CMS structure: one signer, detached content, content type ``id-ct-geofeedCSVwithCRLF``
  (1.2.840.113549.1.9.16.1.47) in both the encapsulated content info and the ``ContentType``
  signed attribute, the same digest algorithm in ``digestAlgorithms``, in the ``SignerInfo`` and
  in the signed attributes;
* the signer: its identifier equals the EE certificate's ``SubjectKeyIdentifier``;
* the EE certificate: no AS identifier extension, no ``inherit`` in the IP address extension;
* the content: the ``messageDigest`` attribute equals the digest of the canonical feed (UTF-8,
  CRLF line ends, no trailing blank lines, the signature lines not covered);
* the coverage: every prefix of the feed, and the range named in the signature header, lies
  inside the address ranges of the EE certificate;
* for RSA with SHA-256, SHA-384 or SHA-512 only, the signature over the signed attributes,
  against the public key *in the embedded certificate*.

What is **not** checked, so the answer is never "verified": the certification path from the EE
certificate to an RPKI trust anchor (RFC 5280 path validation and the RFC 3779 resource
containment along it), the validity times, revocation, that the certificate is on the current
manifest (RFC 9286), and any signature algorithm other than RSA PKCS#1 v1.5. Those need the RPKI
repository and a trust anchor set, and a verdict made without them would say only that whoever
wrote the feed also holds the key of a certificate they wrote. :attr:`Check.verified` is therefore
always False and :meth:`Check.summary` always says ``signature not verified``.

The input is untrusted: the DER reader refuses indefinite lengths, bounds its depth and never reads
past its buffer; every malformed input becomes a problem string, not an exception.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network

from ipcontext.sources.geofeed import _prefix

__all__ = ["GEOFEED_CONTENT_TYPE", "Check", "check"]

GEOFEED_CONTENT_TYPE = "1.2.840.113549.1.9.16.1.47"
"""``id-ct-geofeedCSVwithCRLF`` (RFC 9632 section 5)."""

_MAX_BLOCK_LINES = 400
_MAX_DER = 64 * 1024

_OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
_OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
_OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
_OID_SKI = "2.5.29.14"
_OID_IP_BLOCKS = "1.3.6.1.5.5.7.1.7"
_OID_AS_IDS = "1.3.6.1.5.5.7.1.8"
_OID_RSA = "1.2.840.113549.1.1.1"
# (name, DigestInfo prefix up to the digest octets); the SHA-2 family of RFC 8017 section 9.2.
_DIGESTS = {
    "2.16.840.1.101.3.4.2.1": (
        "sha256",
        bytes.fromhex("3031300d060960864801650304020105000420"),
    ),
    "2.16.840.1.101.3.4.2.2": (
        "sha384",
        bytes.fromhex("3041300d060960864801650304020205000430"),
    ),
    "2.16.840.1.101.3.4.2.3": (
        "sha512",
        bytes.fromhex("3051300d060960864801650304020305000440"),
    ),
}
_RSA_SIGNATURES = {
    _OID_RSA,
    "1.2.840.113549.1.1.11",
    "1.2.840.113549.1.1.12",
    "1.2.840.113549.1.1.13",
}
_HEAD = re.compile(r"#\s*RPKI Signature:\s*(.+?)\s*")
_TAIL = re.compile(r"#\s*End Signature:\s*(.+?)\s*")
_Range = tuple[int, int, int]  # (address family 4 or 6, first, last), inclusive


class _BadError(Exception):
    """A malformed structure; the message becomes a problem."""


@dataclass(frozen=True, slots=True)
class Check:
    """What :func:`check` found. ``problems`` empty means every offline check passed, nothing more."""

    signed: bool
    problems: tuple[str, ...] = ()
    header_range: str | None = None
    digest_ok: bool | None = None
    key_signature_ok: bool | None = None
    """The RSA signature against the embedded certificate's key; None when not attempted."""
    resources: tuple[_Range, ...] = field(default=(), repr=False)
    verified: bool = field(default=False, init=False)
    """Always False: no certification path to a trust anchor is built."""

    @property
    def structure_ok(self) -> bool:
        return self.signed and not self.problems

    def summary(self) -> str:
        if not self.signed:
            return "unsigned"
        if self.problems:
            return "signature not verified; authenticator invalid: " + "; ".join(self.problems)
        done = ["structure", "address coverage", "content digest"]
        if self.key_signature_ok:
            done.append("signature against the embedded certificate's key")
        return (
            "signature not verified: only the "
            + ", ".join(done)
            + " were checked; the certificate is not validated to an RPKI trust anchor, and "
            "validity, revocation and the manifest are not checked"
        )


# ---------------------------------------------------------------------------------------------
# Locating the block


def _split(lines: Iterable[str]) -> tuple[list[str], str | None, list[str], list[str]]:
    """(feed lines, header range, base64 lines, problems)."""
    text = [line.rstrip("\r\n") for line in lines]
    start = next((i for i, line in enumerate(text) if _HEAD.fullmatch(line.strip())), None)
    if start is None:
        return text, None, [], []
    problems: list[str] = []
    feed, block = text[:start], text[start:]
    head = _HEAD.fullmatch(block[0].strip())
    first = head.group(1) if head else ""
    body: list[str] = []
    end = None
    for index, line in enumerate(block[1:], start=1):
        tail = _TAIL.fullmatch(line.strip())
        if tail:
            end = index
            if tail.group(1) != first:
                problems.append("the End Signature range differs from the RPKI Signature range")
            break
        if _HEAD.fullmatch(line.strip()):
            problems.append("more than one authenticator")
        elif not line.startswith("#"):
            problems.append("the signature block is interrupted by a line that is not a comment")
            break
        else:
            body.append(line[1:].strip())
        if index > _MAX_BLOCK_LINES:
            problems.append("the signature block is too long")
            break
    if end is None:
        problems.append("no End Signature line")
    elif any(line.strip() for line in block[end + 1 :]):
        problems.append("text after the End Signature line")
    return feed, first, body, problems


def canonical(feed: list[str]) -> bytes:
    """The signed content: UTF-8, one CRLF after every line, no trailing blank lines."""
    lines = list(feed)
    while lines and not lines[-1].strip():
        lines.pop()
    return b"".join(line.encode("utf-8") + b"\r\n" for line in lines)


# ---------------------------------------------------------------------------------------------
# A small DER reader


@dataclass(frozen=True, slots=True)
class _Node:
    tag: int
    content: bytes
    raw: bytes

    @property
    def constructed(self) -> bool:
        return bool(self.tag & 0x20)

    def children(self) -> list[_Node]:
        if not self.constructed:
            raise _BadError("a primitive value where a structure was expected")
        return _read_all(self.content)


def _read(data: bytes, pos: int = 0) -> tuple[_Node, int]:
    if pos + 2 > len(data):
        raise _BadError("truncated DER")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise _BadError("high tag numbers are not used here")
    length = data[pos + 1]
    cursor = pos + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 3 or cursor + count > len(data):
            raise _BadError("indefinite or oversized DER length")
        length = int.from_bytes(data[cursor : cursor + count], "big")
        cursor += count
    end = cursor + length
    if end > len(data):
        raise _BadError("DER length runs past the buffer")
    return _Node(tag, data[cursor:end], data[pos:end]), end


def _read_all(data: bytes) -> list[_Node]:
    nodes: list[_Node] = []
    pos = 0
    while pos < len(data):
        node, pos = _read(data, pos)
        nodes.append(node)
        if len(nodes) > 4096:
            raise _BadError("too many elements")
    return nodes


def _seq(node: _Node, what: str) -> list[_Node]:
    if node.tag != 0x30:
        raise _BadError(f"{what} is not a SEQUENCE")
    return node.children()


def _oid(node: _Node) -> str:
    if node.tag != 0x06 or not node.content or node.content[-1] & 0x80:
        raise _BadError("malformed OBJECT IDENTIFIER")
    arcs: list[int] = []
    value = 0
    for byte in node.content:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    first = arcs[0]
    head = [first // 40, first % 40] if first < 80 else [2, first - 80]
    return ".".join(str(arc) for arc in head + arcs[1:])


def _int(node: _Node) -> int:
    if node.tag != 0x02 or not node.content:
        raise _BadError("malformed INTEGER")
    return int.from_bytes(node.content, "big", signed=True)


# ---------------------------------------------------------------------------------------------
# The certificate


@dataclass(frozen=True, slots=True)
class _Cert:
    ski: bytes | None
    inherit: bool
    has_as_ids: bool
    ranges: tuple[_Range, ...]
    modulus: int | None
    exponent: int | None


def _bits(node: _Node, width: int) -> tuple[int, int]:
    """The (first, last) address of an RFC 3779 section 2.2.3.8 IPAddress BIT STRING."""
    if node.tag != 0x03 or not node.content:
        raise _BadError("malformed IPAddress")
    unused, data = node.content[0], node.content[1:]
    if unused > 7 or (not data and unused) or len(data) * 8 - unused > width:
        raise _BadError("malformed IPAddress")
    if unused and data[-1] & ((1 << unused) - 1):
        raise _BadError("IPAddress has non-zero padding bits")
    length = len(data) * 8 - unused
    value = int.from_bytes(data, "big") << (width - len(data) * 8) if data else 0
    return value, value | ((1 << (width - length)) - 1)


def _ip_blocks(value: bytes) -> tuple[bool, list[_Range]]:
    inherit = False
    out: list[_Range] = []
    for family in _seq(_read(value)[0], "IPAddrBlocks"):
        parts = _seq(family, "IPAddressFamily")
        if len(parts) != 2 or parts[0].tag != 0x04 or len(parts[0].content) not in (2, 3):
            raise _BadError("malformed IPAddressFamily")
        afi = int.from_bytes(parts[0].content[:2], "big")
        if afi not in (1, 2) or len(parts[0].content) != 2:
            continue  # other families and SAFIs are no use for a geofeed
        version, width = (4, 32) if afi == 1 else (6, 128)
        choice = parts[1]
        if choice.tag == 0x05:
            inherit = True
            continue
        for item in _seq(choice, "addressesOrRanges"):
            if item.tag == 0x03:
                low, high = _bits(item, width)
            else:
                pair = _seq(item, "IPAddressRange")
                if len(pair) != 2:
                    raise _BadError("malformed IPAddressRange")
                low, high = _bits(pair[0], width)[0], _bits(pair[1], width)[1]
            if low > high:
                raise _BadError("an address range ends before it starts")
            out.append((version, low, high))
    return inherit, out


def _cert(node: _Node) -> _Cert:
    top = _seq(node, "the certificate")
    tbs = _seq(top[0], "tbsCertificate")
    index = 1 if tbs[0].tag == 0xA0 else 0  # skip the version, [0] EXPLICIT
    spki = _seq(tbs[index + 5], "subjectPublicKeyInfo")
    modulus = exponent = None
    if _oid(_seq(spki[0], "the key algorithm")[0]) == _OID_RSA and spki[1].tag == 0x03:
        key = _seq(_read(spki[1].content[1:])[0], "RSAPublicKey")
        if len(key) == 2:
            modulus, exponent = int.from_bytes(key[0].content, "big"), _int(key[1])
    ski = None
    inherit = has_as = False
    ranges: list[_Range] = []
    for extension in (n for n in tbs[index + 6 :] if n.tag == 0xA3):
        for item in _seq(extension.children()[0], "Extensions"):
            fields = _seq(item, "Extension")
            value = fields[-1]
            oid = _oid(fields[0])
            if value.tag != 0x04:
                raise _BadError("malformed extension value")
            if oid == _OID_SKI:
                inner = _read(value.content)[0]
                ski = inner.content if inner.tag == 0x04 else None
            elif oid == _OID_IP_BLOCKS:
                found_inherit, found = _ip_blocks(value.content)
                inherit = inherit or found_inherit
                ranges += found
            elif oid == _OID_AS_IDS:
                has_as = True
    return _Cert(ski, inherit, has_as, _merge(ranges), modulus, exponent)


def _merge(ranges: Iterable[_Range]) -> tuple[_Range, ...]:
    out: list[_Range] = []
    for version, low, high in sorted(ranges):
        if out and out[-1][0] == version and low <= out[-1][2] + 1:
            out[-1] = (version, out[-1][1], max(out[-1][2], high))
        else:
            out.append((version, low, high))
    return tuple(out)


def _covered(ranges: tuple[_Range, ...], version: int, low: int, high: int) -> bool:
    return any(v == version and a <= low and high <= b for v, a, b in ranges)


def _range_of(text: str) -> _Range:
    """A signature header range: CIDR, a single address or ``first - last``."""
    first, dash, last = (part.strip() for part in text.partition("-"))
    try:
        if dash:
            low, high = ip_address(first), ip_address(last)
            if low.version != high.version or int(low) > int(high):
                raise ValueError(text)
            return low.version, int(low), int(high)
        net = ip_network(first)
    except ValueError as exc:
        raise _BadError(f"unreadable range {text!r}") from exc
    return net.version, int(net.network_address), int(net.broadcast_address)


def _network_range(network: IPv4Network | IPv6Network) -> _Range:
    return network.version, int(network.network_address), int(network.broadcast_address)


# ---------------------------------------------------------------------------------------------
# The CMS object


def _prefixes(feed: list[str]) -> set[IPv4Network | IPv6Network]:
    """The prefix of every entry line, whether or not its location fields are well formed.

    The RFC 9632 example itself has a region of ``WA`` where RFC 8805 wants ``US-WA``, and the
    coverage rule concerns the prefixes, so it must not depend on the rest of the line.
    """
    found: set[IPv4Network | IPv6Network] = set()
    for line in feed:
        text = line.partition("#")[0].strip().removeprefix("\ufeff")
        network = _prefix(text.partition(",")[0].strip()) if text else None
        if network is not None:
            found.add(network)
    return found


def _verify_rsa(cert: _Cert, digest_oid: str, signed_attrs: bytes, signature: bytes) -> bool | None:
    """RSASSA-PKCS1-v1_5 (RFC 8017 section 8.2.2), against the key inside the certificate."""
    if cert.modulus is None or cert.exponent is None or digest_oid not in _DIGESTS:
        return None
    name, prefix = _DIGESTS[digest_oid]
    size = (cert.modulus.bit_length() + 7) // 8
    if len(signature) != size or int.from_bytes(signature, "big") >= cert.modulus:
        return False
    plain = pow(int.from_bytes(signature, "big"), cert.exponent, cert.modulus).to_bytes(size, "big")
    digest = hashlib.new(name, signed_attrs).digest()
    padding = size - len(prefix) - len(digest) - 3
    expected = b"\x00\x01" + b"\xff" * padding + b"\x00" + prefix + digest
    return padding >= 8 and plain == expected


def _alg(node: _Node) -> str:
    return _oid(_seq(node, "an AlgorithmIdentifier")[0])


def _examine(
    der: bytes, content: bytes, feed: list[str], header: str | None, problems: list[str]
) -> tuple[bool | None, bool | None, tuple[_Range, ...]]:
    outer = _seq(_read(der)[0], "ContentInfo")
    if len(outer) != 2 or _oid(outer[0]) != _OID_SIGNED_DATA or outer[1].tag != 0xA0:
        raise _BadError("not a CMS SignedData")
    signed = _seq(outer[1].children()[0], "SignedData")
    version, digest_algs, encap = signed[0], signed[1], signed[2]
    rest = signed[3:]
    if version.tag != 0x02 or digest_algs.tag != 0x31:
        raise _BadError("malformed SignedData")
    certificates = [n for n in rest if n.tag == 0xA0]
    signer_infos = rest[-1]
    if signer_infos.tag != 0x31:
        raise _BadError("SignedData has no signerInfos")
    algorithms = {_alg(n) for n in digest_algs.children()}

    encap_parts = _seq(encap, "EncapsulatedContentInfo")
    if _oid(encap_parts[0]) != GEOFEED_CONTENT_TYPE:
        problems.append("eContentType is not id-ct-geofeedCSVwithCRLF")
    if len(encap_parts) > 1:
        problems.append("the content is not detached")

    signers = signer_infos.children()
    if len(signers) != 1:
        raise _BadError(f"expected one SignerInfo, found {len(signers)}")
    info = _seq(signers[0], "SignerInfo")
    sid, digest_alg, attrs_node = info[1], _alg(info[2]), info[3]
    if attrs_node.tag != 0xA0:
        raise _BadError("the SignerInfo has no signed attributes")
    sig_alg, signature = _alg(info[4]), info[5]
    if len(algorithms) != 1 or digest_alg not in algorithms:
        problems.append("the digest algorithm differs between SignedData and SignerInfo")
    if digest_alg not in _DIGESTS:
        raise _BadError("unsupported digest algorithm " + digest_alg)

    attributes: dict[str, list[_Node]] = {}
    for attribute in attrs_node.children():
        parts = _seq(attribute, "Attribute")
        attributes.setdefault(_oid(parts[0]), []).extend(parts[1].children())
    content_types = attributes.get(_OID_CONTENT_TYPE, [])
    if len(content_types) != 1 or _oid(content_types[0]) != GEOFEED_CONTENT_TYPE:
        problems.append("the ContentType signed attribute is not id-ct-geofeedCSVwithCRLF")
    digests = attributes.get(_OID_MESSAGE_DIGEST, [])
    if len(digests) != 1 or digests[0].tag != 0x04:
        raise _BadError("the SignerInfo has no single messageDigest attribute")
    digest_ok = hashlib.new(_DIGESTS[digest_alg][0], content).digest() == digests[0].content
    if not digest_ok:
        problems.append("the messageDigest does not match the canonical feed")

    if len(certificates) != 1:
        raise _BadError("no certificate set in the SignedData")
    certs = [_cert(n) for n in certificates[0].children()]
    if sid.tag != 0x80:
        raise _BadError("the signer is not identified by SubjectKeyIdentifier")
    matches = [c for c in certs if c.ski is not None and c.ski == sid.content]
    if len(matches) != 1:
        raise _BadError("no certificate has the signer's SubjectKeyIdentifier")
    cert = matches[0]
    if cert.has_as_ids:
        problems.append("the EE certificate has an AS identifier extension")
    if cert.inherit:
        problems.append("the EE certificate's IP address extension uses inherit")
    if not cert.ranges:
        problems.append("the EE certificate has no IP address resources")
    else:
        for network in _prefixes(feed):
            if not _covered(cert.ranges, *_network_range(network)):
                problems.append(f"{network} is outside the certificate's address resources")
        if header is not None and not _covered(cert.ranges, *_range_of(header)):
            problems.append("the signature header range is outside the certificate's resources")

    # RFC 5652 section 5.4: the signature is over the DER of the attributes as a SET OF.
    signed_attrs = b"\x31" + attrs_node.raw[1:]
    key_ok = None
    if sig_alg in _RSA_SIGNATURES and signature.tag == 0x04:
        key_ok = _verify_rsa(cert, digest_alg, signed_attrs, signature.content)
        if key_ok is False:
            problems.append("the signature does not verify against the certificate's key")
    return digest_ok, key_ok, cert.ranges


def check(lines: Iterable[str], *, expected_range: str | None = None) -> Check:
    """Check the authenticator at the end of a geofeed, if there is one.

    ``expected_range`` is the range of the ``inetnum:`` that points to the feed; RFC 9632 section 5
    says the header range MUST match it.
    """
    feed, header, body, problems = _split(lines)
    if header is None:
        return Check(signed=False)
    if expected_range is not None:
        try:
            if _range_of(header) != _range_of(expected_range):
                problems.append("the header range differs from the inetnum range")
        except _BadError as exc:
            problems.append(str(exc))
    digest_ok = key_ok = None
    resources: tuple[_Range, ...] = ()
    if not body or any(len(line) > 72 for line in body):
        problems.append("the base64 lines are missing or longer than 72 characters")
    else:
        try:
            der = base64.b64decode("".join(body), validate=True)
            if len(der) > _MAX_DER:
                raise _BadError("the signature is too large")
            digest_ok, key_ok, resources = _examine(der, canonical(feed), feed, header, problems)
        except (_BadError, binascii.Error, IndexError, ValueError) as exc:
            problems.append(f"unreadable CMS object: {exc}")
    return Check(True, tuple(problems), header, digest_ok, key_ok, resources)
