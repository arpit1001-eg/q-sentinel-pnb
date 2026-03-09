import socket
import ssl
from cryptography import x509

DEFAULT_PORT = 443

def guess_key_exchange(cipher: str) -> str:
    c = cipher.upper()
    if "ECDHE" in c:
        return "ECDHE"
    if "DHE" in c:
        return "Diffie-Hellman"
    if "RSA" in c:
        return "RSA"
    return "Unknown"

def scan_domain(domain: str, port: int = DEFAULT_PORT) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    with socket.create_connection((domain, port), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
            cipher_name, tls_version, secret_bits = ssock.cipher()
            cert_bin = ssock.getpeercert(True)

    cert = x509.load_der_x509_certificate(cert_bin)
    pub_key = cert.public_key()
    key_type = pub_key.__class__.__name__
    try:
        key_size = pub_key.key_size
    except Exception:
        key_size = None

    return {
        "domain": domain,
        "tls_version": tls_version,
        "cipher": cipher_name,
        "key_exchange": guess_key_exchange(cipher_name),
        "certificate_algorithm": f"{key_type} {key_size}" if key_size else key_type,
        "cert_issuer": cert.issuer.rfc4514_string(),
        "cert_subject": cert.subject.rfc4514_string(),
    }
