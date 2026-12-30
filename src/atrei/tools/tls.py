"""Deterministic assessment of the TLS data captured by the sandboxed ``tlscheck`` probe.

The probe runs inside the sandbox and only reports what it saw. Everything here is offline: it
decodes the captured leaf certificate and turns it, the trust-store verdict and the accepted
protocol versions into a list of problems. Certificate fields are chosen by the scanned server,
so they are stripped of control characters and length-capped before they go anywhere.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import unicodedata
import warnings
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from atrei.policy.scope import host_port, try_parse_ip

EXPIRY_WARNING = timedelta(days=30)
MIN_RSA_BITS = 2048
MIN_EC_BITS = 224
MAX_NAME_LENGTH = 256
MAX_SANS = 100
OBSOLETE_PROTOCOLS = {"TLSv1": "TLS 1.0", "TLSv1.1": "TLS 1.1"}
PROTOCOLS = (*OBSOLETE_PROTOCOLS, "TLSv1.2", "TLSv1.3")
PROTOCOL_STATES = ("accepted", "rejected", "untested")

# OpenSSL X509_V_ERR_* codes reported by the trust-store handshake.
_VERIFY_NOT_YET_VALID = 9
_VERIFY_EXPIRED = 10
_VERIFY_SELF_SIGNED_LEAF = 18

_VECTOR_MEDIUM = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"
_VECTOR_LOW = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"


@dataclass(frozen=True)
class TlsIssue:
    key: str
    title: str
    cwe_id: int
    cvss_vector: str
    description: str
    remediation: str


def _clean(value: object, limit: int = MAX_NAME_LENGTH) -> str:
    text = str(value)
    text = "".join(ch for ch in text if not unicodedata.category(ch).startswith("C"))
    return text[:limit]


def _public_key(certificate: x509.Certificate) -> tuple[str, int | None]:
    key = certificate.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", None
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", None
    return "unknown", None


def _directly_self_signed(certificate: x509.Certificate) -> bool:
    if certificate.issuer != certificate.subject:
        return False
    try:
        certificate.verify_directly_issued_by(certificate)
    except Exception:  # unsupported algorithms raise various types; not proven self-signed
        return False
    return True


def decode_certificate(der: bytes, host: str) -> dict[str, Any]:
    """Decode a DER certificate into a JSON-safe description. Raises ``ValueError``."""
    with warnings.catch_warnings():
        # Malformed-but-parsable server certificates only trigger library warnings.
        warnings.simplefilter("ignore")
        certificate = x509.load_der_x509_certificate(der)
        dns_names: list[str] = []
        ip_addresses: list[str] = []
        try:
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound:
            pass
        else:
            dns_names = san.get_values_for_type(x509.DNSName)
            ip_addresses = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
        try:
            key_type, key_bits = _public_key(certificate)
        except Exception:  # unsupported key algorithm
            key_type, key_bits = "unknown", None
        try:
            signature_hash = certificate.signature_hash_algorithm
        except Exception:  # unsupported signature algorithm
            signature_hash = None
        return {
            "subject": _clean(certificate.subject.rfc4514_string()),
            "issuer": _clean(certificate.issuer.rfc4514_string()),
            "serial_number": format(certificate.serial_number, "x")[:64],
            "not_before": certificate.not_valid_before_utc.isoformat(),
            "not_after": certificate.not_valid_after_utc.isoformat(),
            "dns_names": [_clean(name) for name in dns_names[:MAX_SANS]],
            "ip_addresses": [_clean(ip) for ip in ip_addresses[:MAX_SANS]],
            "hostname_match": _matches(host, dns_names, ip_addresses),
            "key_type": key_type,
            "key_bits": key_bits,
            "signature_hash": signature_hash.name if signature_hash else None,
            "sha256_fingerprint": certificate.fingerprint(hashes.SHA256()).hex(),
            "self_signed": _directly_self_signed(certificate),
        }


def _matches(host: str, dns_names: list[str], ip_addresses: list[str]) -> bool | None:
    """RFC 6125 matching against subject alternative names only (no common-name fallback).

    ``None`` means there is nothing to compare: an IP target and no IP address SAN.
    """
    ip = try_parse_ip(host)
    if ip is not None:
        if not ip_addresses:
            return None
        return any(try_parse_ip(value) == ip for value in ip_addresses)
    name = host.lower().rstrip(".")
    _, _, parent = name.partition(".")
    for raw in dns_names:
        candidate = raw.lower().rstrip(".")
        if candidate == name:
            return True
        # A wildcard covers exactly one label and never a whole top-level domain.
        if candidate.startswith("*.") and "." in parent and candidate[2:] == parent:
            return True
    return False


def parse_probe_output(stdout: str) -> dict[str, Any]:
    """Parse ``tlscheck`` JSON defensively. Returns ``{}`` when there is nothing usable."""
    try:
        raw = json.loads(stdout)
        host = str(raw["host"])
        port = int(raw["port"])
        der = base64.b64decode(str(raw["certificate"]), validate=True)
    except (ValueError, KeyError, TypeError, binascii.Error):
        return {}
    if try_parse_ip(host) is not None:
        host = str(ipaddress.ip_address(host))
    result: dict[str, Any] = {"host": _clean(host), "port": port}

    negotiated = raw.get("negotiated")
    if isinstance(negotiated, dict):
        result["negotiated"] = {
            key: _clean(negotiated[key], 64) if negotiated.get(key) else None
            for key in ("version", "cipher")
        }
    verification = raw.get("verification")
    if isinstance(verification, dict):
        trusted = verification.get("trusted")
        code = verification.get("code")
        result["verification"] = {
            "trusted": trusted if isinstance(trusted, bool) else None,
            "code": code if isinstance(code, int) else None,
            "message": _clean(verification.get("message") or "", 200),
        }
    protocols = raw.get("protocols")
    if isinstance(protocols, dict):
        result["protocols"] = {
            name: protocols[name] for name in PROTOCOLS if protocols.get(name) in PROTOCOL_STATES
        }
    try:
        result["certificate"] = decode_certificate(der, host)
    except Exception as exc:  # hostile certificates must not break run finalization
        result["certificate_error"] = _clean(exc, 200)
    return result


def unchecked(result: Mapping[str, Any]) -> list[str]:
    """Name the checks that did not complete, so that their silence is not read as clean."""
    missing: list[str] = []
    certificate = result.get("certificate")
    if not isinstance(certificate, dict):
        missing.append("certificate")
    elif certificate.get("hostname_match") is None:
        missing.append("host name (IP target and the certificate has no IP SAN)")
    verification = result.get("verification")
    if not isinstance(verification, dict) or verification.get("trusted") is None:
        missing.append("chain trust")
    protocols = result.get("protocols")
    protocols = protocols if isinstance(protocols, dict) else {}
    missing.extend(
        name for name in PROTOCOLS if protocols.get(name) not in ("accepted", "rejected")
    )
    return missing


def assess(result: Mapping[str, Any], *, now: datetime | None = None) -> list[TlsIssue]:
    """Turn a parsed probe result into TLS problems, most fundamental first."""
    now = now or datetime.now(UTC)
    endpoint = host_port(str(result.get("host")), str(result.get("port")))
    issues: list[TlsIssue] = []
    certificate = result.get("certificate")
    issues.extend(
        _certificate_issues(
            endpoint, certificate if isinstance(certificate, dict) else {}, result, now
        )
    )

    protocols = result.get("protocols")
    accepted = [
        name
        for name in OBSOLETE_PROTOCOLS
        if isinstance(protocols, dict) and protocols.get(name) == "accepted"
    ]
    if accepted:
        versions = " and ".join(OBSOLETE_PROTOCOLS[name] for name in accepted)
        issues.append(
            TlsIssue(
                key="obsolete-protocol",
                title="Obsolete TLS protocol version accepted",
                cwe_id=327,
                cvss_vector=_VECTOR_LOW,
                description=(
                    f"{endpoint} agreed to use {versions}. These versions are "
                    "deprecated (RFC 8996) and lack modern cryptographic protections."
                ),
                remediation="Disable TLS 1.0 and 1.1 and require TLS 1.2 or newer.",
            )
        )
    return issues


def _certificate_issues(
    endpoint: str,
    certificate: Mapping[str, Any],
    result: Mapping[str, Any],
    now: datetime,
) -> list[TlsIssue]:
    issues: list[TlsIssue] = []
    expired = not_yet_valid = False
    if certificate:
        not_before = datetime.fromisoformat(certificate["not_before"])
        not_after = datetime.fromisoformat(certificate["not_after"])
        expired = now > not_after
        not_yet_valid = now < not_before
        if expired:
            issues.append(
                TlsIssue(
                    key="expired",
                    title="Expired TLS certificate",
                    cwe_id=298,
                    cvss_vector=_VECTOR_MEDIUM,
                    description=(
                        f"The certificate presented by {endpoint} expired on "
                        f"{not_after.date().isoformat()}."
                    ),
                    remediation="Renew the certificate and automate renewal.",
                )
            )
        elif not_yet_valid:
            issues.append(
                TlsIssue(
                    key="not-yet-valid",
                    title="TLS certificate is not valid yet",
                    cwe_id=298,
                    cvss_vector=_VECTOR_MEDIUM,
                    description=(
                        f"The certificate presented by {endpoint} only becomes valid on "
                        f"{not_before.date().isoformat()}."
                    ),
                    remediation="Deploy a currently valid certificate and check server clocks.",
                )
            )
        elif not_after - now <= EXPIRY_WARNING:
            issues.append(
                TlsIssue(
                    key="expiring",
                    title="TLS certificate expires soon",
                    cwe_id=298,
                    cvss_vector=_VECTOR_LOW,
                    description=(
                        f"The certificate presented by {endpoint} expires on "
                        f"{not_after.date().isoformat()}."
                    ),
                    remediation="Renew the certificate before it expires and automate renewal.",
                )
            )

    verification = result.get("verification")
    verification = verification if isinstance(verification, dict) else {}
    trusted = verification.get("trusted")
    code = verification.get("code")
    self_signed = trusted is not True and (
        bool(certificate.get("self_signed")) or code == _VERIFY_SELF_SIGNED_LEAF
    )
    if self_signed:
        issues.append(
            TlsIssue(
                key="self-signed",
                title="Self-signed TLS certificate",
                cwe_id=295,
                cvss_vector=_VECTOR_MEDIUM,
                description=(
                    f"{endpoint} presents a self-signed certificate. Clients cannot tell it "
                    "apart from an impostor's certificate."
                ),
                remediation="Use a certificate issued by a certificate authority clients trust.",
            )
        )
    elif trusted is False and not (
        # A date failure of the leaf itself is already reported above.
        (code == _VERIFY_EXPIRED and expired) or (code == _VERIFY_NOT_YET_VALID and not_yet_valid)
    ):
        reason = verification.get("message") or "verification failed"
        issues.append(
            TlsIssue(
                key="untrusted-chain",
                title="TLS certificate chain is not trusted",
                cwe_id=295,
                cvss_vector=_VECTOR_MEDIUM,
                description=(
                    f"The certificate chain presented by {endpoint} does not verify against the "
                    f"public trust store: {reason}. This is expected for a private certificate "
                    "authority; confirm that every intended client trusts it and that the "
                    "server sends its intermediate certificates."
                ),
                remediation=(
                    "Serve the complete chain from a certificate authority the intended clients "
                    "trust."
                ),
            )
        )

    if certificate.get("hostname_match") is False:
        issues.append(
            TlsIssue(
                key="hostname-mismatch",
                title="TLS certificate does not match the host name",
                cwe_id=297,
                cvss_vector=_VECTOR_MEDIUM,
                description=(
                    f"No subject alternative name of the certificate presented by {endpoint} "
                    "covers the requested host."
                ),
                remediation="Issue a certificate whose subject alternative names include the host.",
            )
        )

    key_type = certificate.get("key_type")
    key_bits = certificate.get("key_bits")
    minimum = {"RSA": MIN_RSA_BITS, "DSA": MIN_RSA_BITS, "EC": MIN_EC_BITS}.get(str(key_type))
    if minimum and isinstance(key_bits, int) and key_bits < minimum:
        issues.append(
            TlsIssue(
                key="weak-key",
                title="Weak TLS certificate key",
                cwe_id=326,
                cvss_vector=_VECTOR_MEDIUM,
                description=(
                    f"The certificate presented by {endpoint} uses a {key_bits}-bit {key_type} "
                    f"key; at least {minimum} bits are expected."
                ),
                remediation="Reissue the certificate with an RSA 2048+ or ECDSA P-256+ key.",
            )
        )

    signature_hash = certificate.get("signature_hash")
    if signature_hash in {"md5", "sha1"}:
        issues.append(
            TlsIssue(
                key="weak-signature",
                title="TLS certificate signed with a weak hash",
                cwe_id=327,
                cvss_vector=_VECTOR_MEDIUM,
                description=(
                    f"The certificate presented by {endpoint} is signed using "
                    f"{str(signature_hash).upper()}, which is not collision resistant."
                ),
                remediation="Reissue the certificate with a SHA-256 or stronger signature.",
            )
        )
    return issues
