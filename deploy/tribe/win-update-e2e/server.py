"""The two servers of the Windows silent update test (windows-update-e2e.ps1, CI only).

https://tribevpn.com/dl/<file>     (127.0.0.1:443, the name comes from the hosts file) - files of <dir>/dl
http://127.0.0.1:18480/v1/config   - the signed config, contract 1.24.0: windows_update_nonce repeated back

  python server.py keys <dir>    a throw-away Ed25519 config key (prints its public hex) and a TLS root + leaf
  python server.py serve <dir>   serves; <dir>/offer.json is read again for every request:
      {"version": "5.1.127", "url": "https://tribevpn.com/dl/x.exe", "sha256": "...", "recalled": false}
      "silent": true = the body says nothing about the silent update, as production does today
      recalled = the answer to a challenge says the switch is off (the ordinary body still offers).
"""

import base64
import datetime
import http.server
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PEM = serialization.Encoding.PEM
PKCS8 = serialization.PrivateFormat.PKCS8
PLAIN = serialization.NoEncryption()


def write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def make_keys(d):
    key = ed25519.Ed25519PrivateKey.generate()
    write(os.path.join(d, "config.pem"), key.private_bytes(PEM, PKCS8, PLAIN))
    now = datetime.datetime.now(datetime.timezone.utc)

    def cert(name, issuer, pub, signer, ca):
        b = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(issuer)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        )
        if not ca:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("tribevpn.com")]), critical=False)
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        return b.sign(signer, hashes.SHA256())

    root_key, leaf_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Tribe update test root")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tribevpn.com")])
    root = cert(root_name, root_name, root_key.public_key(), root_key, True)
    leaf = cert(leaf_name, root_name, leaf_key.public_key(), root_key, False)
    write(os.path.join(d, "root.cer"), root.public_bytes(serialization.Encoding.DER))
    write(os.path.join(d, "tls.pem"), leaf_key.private_bytes(PEM, PKCS8, PLAIN) + leaf.public_bytes(PEM))
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    print(raw.hex())


def serve(d):
    with open(os.path.join(d, "config.pem"), "rb") as fh:
        key = serialization.load_pem_private_key(fh.read(), None)

    class Config(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            if u.path != "/v1/config":
                self.send_error(404)
                return
            nonce = urllib.parse.parse_qs(u.query).get("windows_update_nonce", [""])[0]
            with open(os.path.join(d, "offer.json"), encoding="utf-8-sig") as fh:
                offer = json.load(fh)
            recalled = bool(nonce) and offer.get("recalled") is True
            doc = {
                "min_app_version": {"windows": "5.0.0"},
                "recommended_version": {"windows": offer["version"]},
                "blocked_versions": {},
                "features": {"windows_self_update": not recalled},
                "urls": {"windows_exe_url": offer["url"], "windows_exe_sha256": offer["sha256"].lower()},
                "numbers": {"windows_update_issued_at": int(time.time())},
            }
            if offer.get("silent") is True:  # production before the contract: nothing of the update in the body
                doc = {
                    "recommended_version": doc["recommended_version"],
                    "features": {},
                    "numbers": {},
                    "urls": {"store_windows": "https://tribevpn.com/dl/TribeVPN.exe"},
                }
                nonce = ""
            if re.fullmatch(r"[0-9a-f]{32}", nonce) and not recalled:
                doc["windows_update_nonce"] = nonce
            body = json.dumps(doc).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Tribe-Sig", base64.b64encode(key.sign(body)).decode())
            self.end_headers()
            self.wfile.write(body)

    class Site(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=os.path.join(d, "site"), **kw)

    site = http.server.ThreadingHTTPServer(("127.0.0.1", 443), Site)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(d, "tls.pem"))
    site.socket = ctx.wrap_socket(site.socket, server_side=True)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    http.server.ThreadingHTTPServer(("127.0.0.1", 18480), Config).serve_forever()


if __name__ == "__main__":
    {"keys": make_keys, "serve": serve}[sys.argv[1]](sys.argv[2])
