"""Creates a self-signed TLS certificate for the portal (dev/demo). The portal then serves TLS 1.3
only.
Usage: python scripts/make_portal_cert.py [hostname-or-ip]"""

import datetime
import ipaddress
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

host = sys.argv[1] if len(sys.argv) > 1 else "localhost"
out = Path(__file__).resolve().parent.parent / "certs"
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
try:
    san = x509.IPAddress(ipaddress.ip_address(host))
except ValueError:
    san = x509.DNSName(host)
now = datetime.datetime.now(datetime.timezone.utc)
cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + datetime.timedelta(days=365))
    .add_extension(x509.SubjectAlternativeName([san]), critical=False)
    .sign(key, hashes.SHA256())
)
(out / "portal.key").write_bytes(
    key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
)
(out / "portal.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
print(f"Wrote certs/portal.crt and certs/portal.key for {host}")
