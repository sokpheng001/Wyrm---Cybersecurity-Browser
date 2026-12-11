#------------------------------------------------------------------------------
# Wyrm — wyrm/security/tlsaudit.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Developer: Kim (TLS/SSL configuration audit)
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""TLS/SSL configuration audit for AUTHORIZED, in-scope hosts (testssl.sh / sslyze style, built in).

For one host[:port] (default 443) this reports, using only the Python standard library's ``ssl``/``socket``:
  * which protocol versions the server accepts — TLS 1.0 / 1.1 are findings, SSL 3.0 is critical, and the
    presence of TLS 1.2 / 1.3 is noted;
  * whether the server negotiates a weak cipher (RC4, 3DES, NULL, EXPORT, or an anonymous/DES suite);
  * certificate health — expired or expiring soon, hostname mismatch, self-signed / untrusted chain, an RSA
    key under 2048 bits, or a SHA-1 signature;
  * whether HSTS (Strict-Transport-Security) is set, via one ordinary HTTPS GET.

Limits: this is a *configuration* audit, not an exploit. What the locally installed OpenSSL refuses to even
attempt (old protocols, weak ciphers at a high security level) is reported as "not tested" rather than as a
clean result, so a pass is never overstated. It makes a small number of ordinary TLS handshakes to the target,
so the caller scope-gates it to the active engagement.
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

META = {"key": "tlsaudit", "name": "TLS / SSL audit",
        "desc": "Protocol versions, weak ciphers, certificate and HSTS problems for a host",
        "active": True, "takes": "host"}

_TIMEOUT = 8
# (label, ssl.TLSVersion, severity when the server ACCEPTS it, note when it does)
_PROTOCOLS = [
    ("SSL 3.0", getattr(ssl.TLSVersion, "SSLv3", None), "critical",
     "SSL 3.0 is broken (POODLE); disable it."),
    ("TLS 1.0", ssl.TLSVersion.TLSv1, "medium",
     "TLS 1.0 is deprecated (PCI-DSS forbids it); disable it and require TLS 1.2+."),
    ("TLS 1.1", ssl.TLSVersion.TLSv1_1, "medium",
     "TLS 1.1 is deprecated; disable it and require TLS 1.2+."),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2, "info", "TLS 1.2 is supported (good)."),
    ("TLS 1.3", ssl.TLSVersion.TLSv1_3, "info", "TLS 1.3 is supported (good)."),
]
_WEAK_TOKENS = ("RC4", "3DES", "DES-", "NULL", "EXP", "EXPORT", "ANON", "ADH", "AECDH", "MD5", "IDEA", "SEED")


def _split_hostport(target: str) -> tuple[str, int]:
    raw = (target or "").strip().strip("'\"")
    if not raw:
        raise ValueError("Enter a host (optionally host:port) to audit.")
    if "://" in raw:
        from urllib.parse import urlsplit
        parts = urlsplit(raw)
        host, port = (parts.hostname or ""), (parts.port or 443)
    elif raw.count(":") == 1 and "]" not in raw:
        host, _, p = raw.partition(":")
        try:
            port = int(p)
        except ValueError:
            raise ValueError(f"“{p}” is not a port number.") from None
    else:
        host, port = raw, 443
    host = host.strip("[]").rstrip(".").lower()
    if not host:
        raise ValueError(f"“{target}” is not a valid host.")
    if not 1 <= port <= 65535:
        raise ValueError(f"Port {port} is out of range.")
    return host, port


def _accepts(host: str, port: int, version) -> tuple[bool, str | None, str | None]:
    """Try a handshake pinned to exactly one protocol version. Returns (accepted, cipher_name, note).
    note is set when the local OpenSSL can't offer that version at all (so we can't conclude anything)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, OSError):
        return False, None, "not tested (this OpenSSL build can't offer it)"
    # allow old/weak suites so an old-protocol handshake can actually complete where OpenSSL permits it
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    try:
        with socket.create_connection((host, port), timeout=_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cipher = ss.cipher()
                return True, (cipher[0] if cipher else None), None
    except (ssl.SSLError, ConnectionResetError):
        return False, None, None   # server refused this version — the normal, secure case for old protocols
    except (socket.timeout, OSError) as e:
        return False, None, f"not tested ({type(e).__name__})"


def _trust_context():
    """A verifying context using the same CA bundle the rest of Wyrm trusts (certifi when available, so the
    packaged app verifies chains the same way requests does), falling back to the system store."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:  # noqa: BLE001  # NOSONAR - certifi missing/unreadable: use the system store
        return ssl.create_default_context()


def _get_cert(host: str, port: int):
    """Fetch the server certificate two ways: parsed dict (verified against the trusted CA store, to learn trust)
    and raw DER (unverified, so we always get the cert even when the chain is untrusted)."""
    trusted, trust_error = True, ""
    vctx = _trust_context()
    try:
        with socket.create_connection((host, port), timeout=_TIMEOUT) as sock:
            with vctx.wrap_socket(sock, server_hostname=host) as ss:
                ss.getpeercert()
    except ssl.SSLCertVerificationError as e:
        trusted, trust_error = False, (e.verify_message or str(e))
    except (ssl.SSLError, socket.timeout, OSError) as e:
        trusted, trust_error = False, str(e)
    der = None
    uctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    uctx.check_hostname = False
    uctx.verify_mode = ssl.CERT_NONE
    try:
        uctx.set_ciphers("ALL:@SECLEVEL=0")   # so a weak-key/old cert handshake still completes to read the cert
    except ssl.SSLError:
        pass
    try:
        with socket.create_connection((host, port), timeout=_TIMEOUT) as sock:
            with uctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
    except (ssl.SSLError, socket.timeout, OSError):
        der = None
    return der, trusted, trust_error


def _cert_findings(der: bytes, host: str, trusted: bool, trust_error: str) -> list:
    out = []
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa
        cert = x509.load_der_x509_certificate(der)
    except Exception as e:  # noqa: BLE001  # NOSONAR - a parse failure must not crash the audit
        return [{"title": "Certificate could not be parsed", "severity": "info",
                 "detail": f"The server's certificate could not be read ({type(e).__name__}).", "evidence": ""}]
    now = datetime.now(timezone.utc)
    not_after = cert.not_valid_after_utc
    days = (not_after - now).days
    subject = cert.subject.rfc4514_string()
    if not_after < now:
        out.append({"title": "Certificate is expired", "severity": "high",
                    "detail": f"Expired on {not_after:%Y-%m-%d}. Browsers will warn and block.",
                    "evidence": subject})
    elif days <= 30:
        out.append({"title": "Certificate expires soon", "severity": "medium",
                    "detail": f"Expires in {days} day(s), on {not_after:%Y-%m-%d}. Renew it before then.",
                    "evidence": subject})
    try:
        issuer_eq_subject = cert.issuer == cert.subject
    except ValueError:
        issuer_eq_subject = False
    if issuer_eq_subject:
        out.append({"title": "Self-signed certificate", "severity": "medium",
                    "detail": "The certificate is self-signed, so clients can't verify the server's identity.",
                    "evidence": subject})
    elif not trusted:
        out.append({"title": "Certificate chain is not trusted", "severity": "medium",
                    "detail": f"The chain didn't verify against the system CA store: {trust_error}.",
                    "evidence": subject})
    # hostname match (independent of chain trust). ssl.match_hostname was removed in Python 3.12, so match the
    # host against the certificate's SAN DNS entries (and the CN as a fallback) ourselves.
    if not _host_matches(cert, host):
        out.append({"title": "Certificate hostname mismatch", "severity": "high",
                    "detail": f"The certificate is not valid for “{host}”.", "evidence": subject})
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey) and pub.key_size < 2048:
        out.append({"title": "Weak certificate key", "severity": "high",
                    "detail": f"The RSA key is {pub.key_size}-bit; use 2048-bit or stronger.", "evidence": subject})
    sig = (cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "").lower()
    if sig in ("sha1", "md5"):
        out.append({"title": f"Weak certificate signature ({sig.upper()})", "severity": "medium",
                    "detail": f"The certificate is signed with {sig.upper()}, which is no longer collision-safe.",
                    "evidence": subject})
    return out


def _name_matches(pattern: str, host: str) -> bool:
    """RFC 6125-ish match: case-insensitive, with a single leftmost '*' wildcard that matches one label only."""
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if not pattern:
        return False
    if pattern.startswith("*."):
        suffix = pattern[1:]            # ".example.com"
        if not host.endswith(suffix):
            return False
        left = host[: -len(suffix)]
        return bool(left) and "." not in left    # '*' spans exactly one label
    return pattern == host


def _cert_names(cert) -> list[str]:
    """DNS names the certificate is valid for: SAN DNS entries, plus the subject CN as a fallback."""
    from cryptography import x509
    names: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names.extend(san.get_values_for_type(x509.DNSName))
    except Exception:  # noqa: BLE001  # NOSONAR - no SAN extension
        pass
    try:
        from cryptography.x509.oid import NameOID
        attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if attrs:
            names.append(attrs[0].value)
    except Exception:  # noqa: BLE001  # NOSONAR
        pass
    return names


def _host_matches(cert, host: str) -> bool:
    return any(_name_matches(n, host) for n in _cert_names(cert))


def _hsts_finding(host: str, port: int, proxies, verify) -> list:
    import requests
    url = f"https://{host}:{port}/" if port != 443 else f"https://{host}/"
    try:
        r = requests.get(url, timeout=_TIMEOUT, proxies=proxies, verify=verify,
                         headers={"User-Agent": "Wyrm (TLS audit)"}, allow_redirects=True)
    except requests.RequestException:
        return []
    hsts = r.headers.get("Strict-Transport-Security", "").strip()
    if not hsts:
        return [{"title": "HSTS not set", "severity": "low",
                 "detail": "No Strict-Transport-Security header, so a network attacker can strip HTTPS on the "
                           "first visit. Add HSTS with a long max-age once HTTPS is reliable.", "evidence": ""}]
    import re
    m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
    age = int(m.group(1)) if m else 0
    if age < 15552000:   # < 180 days
        return [{"title": "HSTS max-age is short", "severity": "info",
                 "detail": f"Strict-Transport-Security max-age is {age}s; 15552000 (180 days) or more is "
                           "recommended.", "evidence": hsts}]
    return []


def run(target, proxies=None, verify=True, should_stop=None, progress=None) -> dict:
    host, port = _split_hostport(target)
    findings, protos_ok, notes = [], [], []

    def done():
        return bool(should_stop and should_stop())

    for i, (label, version, sev, note) in enumerate(_PROTOCOLS):
        if version is None:
            continue
        if done():
            break
        if progress:
            progress(int(i * 60 / len(_PROTOCOLS)))
        accepted, cipher, unavailable = _accepts(host, port, version)
        if unavailable:
            notes.append(f"{label}: {unavailable}")
            continue
        if accepted:
            protos_ok.append(label)
            if sev != "info":
                findings.append({"title": f"{label} is enabled", "severity": sev, "detail": note,
                                 "evidence": f"negotiated cipher: {cipher}" if cipher else ""})
            if cipher and any(tok in cipher.upper() for tok in _WEAK_TOKENS):
                findings.append({"title": f"Weak cipher accepted ({cipher})", "severity": "high",
                                 "detail": f"The server negotiated {cipher} on {label}. Disable RC4/3DES/EXPORT/"
                                           "NULL and anonymous ciphers.", "evidence": label})
    if "TLS 1.2" not in protos_ok and "TLS 1.3" not in protos_ok and not done():
        findings.append({"title": "No modern TLS (1.2/1.3) negotiated", "severity": "high",
                         "detail": "The audit couldn't complete a TLS 1.2 or 1.3 handshake. Check the server "
                                   "supports a modern protocol.", "evidence": "; ".join(notes)})

    if not done():
        if progress:
            progress(70)
        der, trusted, trust_error = _get_cert(host, port)
        if der:
            findings.extend(_cert_findings(der, host, trusted, trust_error))
        elif not trusted:
            # couldn't read the raw cert, but the verifying handshake told us why it's untrusted — report that
            low = trust_error.lower()
            if "expired" in low:
                findings.append({"title": "Certificate is expired", "severity": "high",
                                 "detail": "The server's certificate has expired; browsers will warn and block.",
                                 "evidence": trust_error})
            elif "hostname mismatch" in low or "not valid for" in low:
                findings.append({"title": "Certificate hostname mismatch", "severity": "high",
                                 "detail": f"The certificate is not valid for “{host}”.", "evidence": trust_error})
            elif "self" in low and "signed" in low:
                findings.append({"title": "Self-signed certificate", "severity": "medium",
                                 "detail": "The certificate is self-signed; clients can't verify the server.",
                                 "evidence": trust_error})
            else:
                findings.append({"title": "Certificate chain is not trusted", "severity": "medium",
                                 "detail": f"The certificate chain didn't verify: {trust_error}.",
                                 "evidence": trust_error})
        else:
            findings.append({"title": "Could not retrieve the certificate", "severity": "info",
                             "detail": "The server didn't complete a handshake we could read a certificate from.",
                             "evidence": "; ".join(notes)})

    if not done():
        if progress:
            progress(90)
        findings.extend(_hsts_finding(host, port, proxies, verify))

    if progress:
        progress(100)
    for f in findings:
        f.setdefault("url", f"https://{host}:{port}/")
    highest = next((s for s in ("critical", "high", "medium", "low")
                    if any(f["severity"] == s for f in findings)), "")
    summary = (f"TLS audit of {host}:{port} — {len(findings)} finding(s)"
               + (f", highest {highest}" if highest else "; no issues")
               + (f". Protocols: {', '.join(protos_ok) or 'none negotiated'}."))
    return {"target": f"{host}:{port}", "findings": findings, "summary": summary,
            "protocols": protos_ok, "notes": notes}
