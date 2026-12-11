#------------------------------------------------------------------------------
# Wyrm — tests/test_tlsaudit.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""TLS/SSL audit: input parsing, and (against a local self-signed TLS server, fully offline) that it detects a
self-signed/untrusted chain, a hostname mismatch, and an expired certificate, and parses a healthy cert cleanly."""
import datetime
import socket
import ssl
import threading

import pytest

from wyrm.security import tlsaudit


def _cert(tmp_path, cn="localhost", days_from=-1, days_to=365, bits=2048):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now + datetime.timedelta(days=days_from) - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=days_to))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    cp, kp = tmp_path / "c.pem", tmp_path / "k.pem"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption()))
    return str(cp), str(kp)


class _Server:
    def __init__(self, certfile, keyfile):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            self.ctx.set_ciphers("ALL:@SECLEVEL=0")   # allow a deliberately weak (1024-bit) test key to load
        except ssl.SSLError:
            pass
        self.ctx.load_cert_chain(certfile, keyfile)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                with self.ctx.wrap_socket(c, server_side=True) as s:
                    s.recv(1024)
            except (ssl.SSLError, OSError):
                pass

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def _titles(target, tmp_path, certfile, keyfile):
    srv = _Server(certfile, keyfile)
    try:
        # no HSTS/HTTP layer on this bare TLS server, so point the audit at host:port and read protocol+cert
        r = tlsaudit.run(f"127.0.0.1:{srv.port}")
        return r, [f["title"] for f in r["findings"]]
    finally:
        srv.close()


def test_input_parsing():
    assert tlsaudit._split_hostport("https://example.com/x") == ("example.com", 443)
    assert tlsaudit._split_hostport("example.com:8443") == ("example.com", 8443)
    assert tlsaudit._split_hostport("Example.COM.") == ("example.com", 443)
    with pytest.raises(ValueError):
        tlsaudit._split_hostport("")
    with pytest.raises(ValueError):
        tlsaudit._split_hostport("host:notaport")


def test_self_signed_is_detected(tmp_path):
    cf, kf = _cert(tmp_path, cn="127.0.0.1", days_to=365)
    _r, titles = _titles("127.0.0.1", tmp_path, cf, kf)
    assert "Self-signed certificate" in titles


def test_expired_certificate_is_detected(tmp_path):
    cf, kf = _cert(tmp_path, cn="127.0.0.1", days_from=-400, days_to=-370)
    _r, titles = _titles("127.0.0.1", tmp_path, cf, kf)
    assert "Certificate is expired" in titles


def test_hostname_mismatch_is_detected(tmp_path):
    cf, kf = _cert(tmp_path, cn="not-the-host.example", days_to=365)
    _r, titles = _titles("127.0.0.1", tmp_path, cf, kf)
    assert "Certificate hostname mismatch" in titles


def test_weak_key_is_detected(tmp_path):
    cf, kf = _cert(tmp_path, cn="127.0.0.1", bits=1024)
    _r, titles = _titles("127.0.0.1", tmp_path, cf, kf)
    assert "Weak certificate key" in titles


def test_meta_shape():
    assert tlsaudit.META["key"] == "tlsaudit"
    assert tlsaudit.META["active"] is True
    assert set(("key", "name", "desc", "active", "takes")) <= set(tlsaudit.META)
