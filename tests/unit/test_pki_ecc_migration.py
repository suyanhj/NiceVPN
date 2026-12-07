"""Real EasyRSA mixed-PKI and full CA migration regression tests."""
from pathlib import Path
from types import SimpleNamespace
import json
import shutil

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app.services.cert.crypto_inspector import read_cert, scan_pki, serial, serial_equal, inline_block
from app.services.cert.migration import make_plan, migrate_payload, require_maintenance
from app.services.easyrsa.wrapper import EasyRSAWrapper
from app.storage.sqlite_store import SqliteStore


class LegacyRSA(EasyRSAWrapper):
    def _run(self, args, env_extra=None, stdin_text=None):
        # Only the test fixture uses legacy RSA; production always pins ECC.
        import os
        import subprocess
        env = dict(os.environ, EASYRSA_PKI=self.pki_dir, EASYRSA_BATCH="1",
                   EASYRSA_ALGO="rsa", EASYRSA_KEY_SIZE="2048", EASYRSA_DIGEST="sha256")
        env.update(env_extra or {})
        return subprocess.run([self.easyrsa_bin, *args], env=env, input=stdin_text,
                              text=True, capture_output=True, check=True)


@pytest.fixture
def legacy_payload(tmp_path):
    binary = shutil.which("easyrsa") or "/usr/share/easy-rsa/easyrsa"
    if not Path(binary).is_file():
        pytest.skip("EasyRSA not installed")
    payload = tmp_path / "payload"
    app = payload / "app"
    app.mkdir(parents=True)
    vpn = payload / "openvpn"
    vpn.mkdir()
    pki = vpn / "pki"
    wrapper = LegacyRSA(binary, str(pki))
    wrapper.init_pki()
    wrapper.build_ca(common_name="NiceVPN-legacy")
    wrapper.gen_req("server")
    wrapper.sign_req("server", "server")
    wrapper.gen_req("alice", passphrase="test-password")
    wrapper.sign_req("client", "alice")
    wrapper.gen_crl()
    (pki / "tc2-clients").mkdir()
    (pki / "tc2-clients/alice.key").write_text("test-symmetric-key")
    profiles = vpn / "mgmt/ovpn"
    profiles.mkdir(parents=True)
    profile = "client\nremote old.example 1194\n"
    for block, path in (("ca", pki / "ca.crt"), ("cert", pki / "issued/alice.crt"),
                        ("key", pki / "private/alice.key")):
        profile += f"<{block}>\n{path.read_text().strip()}\n</{block}>\n"
    profile += "<tls-crypt-v2>\ntest-symmetric-key\n</tls-crypt-v2>\n"
    (profiles / "alice.ovpn").write_text(profile)
    (app / "config.json").write_text(json.dumps({
        "easyrsa_dir": binary, "openvpn_conf_dir": "/etc/openvpn",
    }))
    store = SqliteStore(app / "nicevpn.db")
    store.upsert_group({"id": "g1", "name": "test", "status": "active"})
    store.upsert_user({"username": "alice", "group_id": "g1", "status": "active",
                       "password_enabled": True, "ovpn_file_path": "/etc/openvpn/mgmt/ovpn/alice.ovpn",
                       "cert_serial": serial(read_cert(pki / "issued/alice.crt")),
                       "virtual_ip": "10.8.0.2"})
    return payload


def test_scan_plan_and_mixed_ca_rekey(legacy_payload):
    payload = legacy_payload
    pki = payload / "openvpn/pki"
    profiles = payload / "openvpn/mgmt/ovpn"
    before_ca = (pki / "ca.crt").read_bytes()
    before_server = (pki / "issued/server.crt").read_bytes()
    before_client = read_cert(pki / "issued/alice.crt")
    report = scan_pki(pki, profiles)
    assert report["ca"]["algorithm"] == "RSA"
    assert report["profiles"][0]["matches_pki"]
    assert make_plan(report, names=["alice"], all_certs=False, include_ca=False)["targets"] == ["alice"]
    result = migrate_payload(payload, names=["alice"], all_certs=False, include_ca=False,
                             password_reader=lambda _: "test-password")
    assert result["targets"] == ["alice"]
    assert (pki / "ca.crt").read_bytes() == before_ca
    assert (pki / "issued/server.crt").read_bytes() == before_server
    cert = read_cert(pki / "issued/alice.crt")
    assert cert.public_key().curve.name == "secp384r1"
    assert cert.serial_number != before_client.serial_number
    cert.verify_directly_issued_by(read_cert(pki / "ca.crt"))
    crl = x509.load_pem_x509_crl((pki / "crl.pem").read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(before_client.serial_number)
    profile = (profiles / "alice.ovpn").read_text()
    assert "remote old.example 1194" in profile
    assert inline_block(profile, "tls-crypt-v2") == "test-symmetric-key"
    with pytest.raises(TypeError):
        serialization.load_pem_private_key(inline_block(profile, "key").encode(), password=None)
    serialization.load_pem_private_key(inline_block(profile, "key").encode(), password=b"test-password")
    user = SqliteStore(payload / "app/nicevpn.db").get_user("alice")
    assert user["virtual_ip"] == "10.8.0.2"
    assert user["group_id"] == "g1"
    assert user["cert_serial"] == serial(cert)
    assert EasyRSAWrapper("unused", str(pki)).get_cert_info("alice")["serial"] == serial(cert)
    assert make_plan(scan_pki(pki, profiles), names=["alice"], all_certs=False,
                     include_ca=False)["targets"] == []


def test_full_ca_migration_is_idempotent(legacy_payload):
    payload = legacy_payload
    pki = payload / "openvpn/pki"
    profiles = payload / "openvpn/mgmt/ovpn"
    old_ca = read_cert(pki / "ca.crt")
    result = migrate_payload(payload, names=[], all_certs=True, include_ca=True,
                             password_reader=lambda _: "test-password")
    assert result["include_ca"]
    new_ca = read_cert(pki / "ca.crt")
    assert new_ca.subject == old_ca.subject
    assert new_ca.public_key().curve.name == "secp384r1"
    for name in ("alice", "server"):
        cert = read_cert(pki / "issued" / f"{name}.crt")
        cert.verify_directly_issued_by(new_ca)
        assert cert.public_key().curve.name == "secp384r1"
    plan = make_plan(scan_pki(pki, profiles), names=[], all_certs=True, include_ca=True)
    assert not plan["include_ca"]
    assert plan["targets"] == []


def test_wrong_password_does_not_touch_pki(legacy_payload):
    pki = legacy_payload / "openvpn/pki"
    index = (pki / "index.txt").read_bytes()
    with pytest.raises(ValueError):
        migrate_payload(legacy_payload, names=["alice"], all_certs=False, include_ca=False,
                        password_reader=lambda _: "incorrect")
    assert (pki / "index.txt").read_bytes() == index


def test_plan_rejects_unknown_or_unmanaged_names():
    report = {"ca": {"algorithm": "RSA", "target_key": False, "target_digest": False},
              "certificates": [{"name": "unknown", "status": "V", "role": "unknown",
                                "cn": "unknown", "target_key": False, "target_digest": False}]}
    assert make_plan(report, names=[], all_certs=True, include_ca=False)["blocked"] == ["unknown"]
    with pytest.raises(ValueError):
        make_plan(report, names=["missing"], all_certs=False, include_ca=False)


def test_maintenance_blocks_active_service(monkeypatch):
    import subprocess
    monkeypatch.setattr("app.services.openvpn.instance.iter_all_openvpn_instance_names",
                        lambda: ["server"])
    monkeypatch.setattr(subprocess, "run",
                        lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout="active\n"))
    with pytest.raises(RuntimeError, match="openvpn-mgmt"):
        require_maintenance()


@pytest.mark.parametrize(("number", "expected"), [
    (0x1, "01"),
    (0xAB, "AB"),
    (0xABC, "0ABC"),
    (0xABCD, "ABCD"),
    (0x09532A33397B59AF7A151639F0E59312, "09532A33397B59AF7A151639F0E59312"),
])
def test_certificate_serial_matches_easyrsa_byte_aligned_hex(number, expected):
    assert serial(SimpleNamespace(serial_number=number)) == expected
    assert serial_equal(expected, format(number, "x"))
