"""Read-only X.509 and inline OVPN inspection; never emit private key material."""
from pathlib import Path
from datetime import datetime, timezone
import re

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.core.constants import VPN_CERT_CURVE, VPN_CERT_DIGEST


def read_cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def serial(cert: x509.Certificate) -> str:
    # OpenSSL/EasyRSA index.txt uses uppercase, byte-aligned hex.
    # Keep a leading zero for odd-length values (e.g. 0ABC, not ABC).
    value = format(cert.serial_number, "X")
    return value.zfill(len(value) + len(value) % 2)


def cn(cert: x509.Certificate) -> str:
    values = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(values) != 1:
        raise ValueError("证书必须包含唯一 CN")
    return values[0].value


def serial_equal(a: str, b: str) -> bool:
    try:
        return int(a, 16) == int(b, 16)
    except (ValueError, TypeError):
        return False


def index_rows(pki: Path) -> list[dict]:
    rows = []
    for line in (pki / "index.txt").read_text(encoding="utf-8").splitlines():
        fields = line.split("\t")
        if len(fields) != 6 or fields[0] not in {"V", "R", "E"}:
            raise ValueError("无法解析 PKI index.txt")
        rows.append({"status": fields[0], "serial": fields[3], "subject": fields[5]})
    return rows


def role(cert: x509.Certificate) -> str:
    try:
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return "ca"
    except x509.ExtensionNotFound:
        pass
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return "unknown"
    if ExtendedKeyUsageOID.SERVER_AUTH in eku and ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
        return "server"
    if ExtendedKeyUsageOID.CLIENT_AUTH in eku and ExtendedKeyUsageOID.SERVER_AUTH not in eku:
        return "client"
    return "unknown"


def describe(cert: x509.Certificate) -> dict:
    key = cert.public_key()
    curve = key.curve.name if isinstance(key, ec.EllipticCurvePublicKey) else None
    algorithm = "ECC" if curve else "RSA" if isinstance(key, rsa.RSAPublicKey) else type(key).__name__
    digest = cert.signature_hash_algorithm
    return {
        "cn": cn(cert), "serial": serial(cert), "role": role(cert),
        "algorithm": algorithm, "key_bits": getattr(key, "key_size", None),
        "curve": curve, "signature": cert.signature_algorithm_oid.dotted_string,
        "digest": digest.name if digest else None,
        "target_key": curve == VPN_CERT_CURVE,
        "target_digest": bool(digest and digest.name == VPN_CERT_DIGEST),
        "expires_at": cert.not_valid_after_utc.isoformat(),
    }


def inline_block(profile: str, name: str) -> str:
    pattern = rf"(?ms)^[ \t]*<{name}>[ \t]*\r?\n(.*?)^[ \t]*</{name}>[ \t]*$"
    found = re.findall(pattern, profile)
    if len(found) != 1:
        raise ValueError(f"OVPN 必须包含唯一内嵌 {name} 块")
    return found[0].strip()


def replace_inline_block(profile: str, name: str, value: str) -> str:
    inline_block(profile, name)
    pattern = rf"(?ms)(^[ \t]*<{name}>[ \t]*\r?\n).*?(^[ \t]*</{name}>[ \t]*$)"
    return re.sub(pattern, lambda m: m[1] + value.strip() + "\n" + m[2], profile)


def scan_pki(pki: Path, profiles: Path) -> dict:
    rows = index_rows(pki)
    from cryptography.hazmat.primitives import hashes
    root_cert = read_cert(pki / "ca.crt")
    ca = describe(root_cert)
    certs = []
    for path in sorted((pki / "issued").glob("*.crt")):
        try:
            item = describe(read_cert(path))
            matches = [r for r in rows if serial_equal(r["serial"], item["serial"])]
            item["status"] = matches[0]["status"] if len(matches) == 1 else "unknown"
            if item["status"] == "V" and datetime.fromisoformat(item["expires_at"]) <= datetime.now(timezone.utc):
                item["status"] = "E"
            item["name"] = path.stem
            certs.append(item)
        except Exception:
            certs.append({"name": path.stem, "status": "unreadable"})
    ovpns = []
    for path in sorted(profiles.glob("*.ovpn")):
        try:
            content = path.read_text(encoding="utf-8")
            leaf_cert = x509.load_pem_x509_certificate(inline_block(content, "cert").encode())
            ca_cert = x509.load_pem_x509_certificate(inline_block(content, "ca").encode())
            leaf = describe(leaf_cert)
            embedded_ca = describe(ca_cert)
            current = next((item for item in certs if item["name"] == path.stem), {})
            ovpns.append({"name": path.stem, "algorithm": leaf["algorithm"], "curve": leaf["curve"],
                          "serial": leaf["serial"], "ca_algorithm": embedded_ca["algorithm"],
                          "matches_pki": serial_equal(leaf["serial"], current.get("serial")) and
                          ca_cert.fingerprint(hashes.SHA256()) == root_cert.fingerprint(hashes.SHA256()) and
                          leaf_cert.fingerprint(hashes.SHA256()) == read_cert(pki / "issued" / f"{path.stem}.crt").fingerprint(hashes.SHA256())})
        except Exception:
            ovpns.append({"name": path.stem, "status": "unreadable"})
    return {"ca": ca, "certificates": certs, "profiles": ovpns,
            "index_counts": {s: sum(r["status"] == s for r in rows) for s in ("V", "R", "E")}}
