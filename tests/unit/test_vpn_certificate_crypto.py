"""VPN 新证书的 ECC 策略及真实 OpenSSL/EasyRSA 验证。"""
from pathlib import Path
import shutil
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from app.services.easyrsa.wrapper import EasyRSAWrapper
from app.services.openvpn import upgrade


def _assert_ecc_certificate(path: Path) -> None:
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    public_key = cert.public_key()
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    assert public_key.curve.name == "secp384r1"
    assert cert.signature_hash_algorithm.name == "sha384"


def test_easyrsa_overrides_legacy_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("EASYRSA_ALGO", "rsa")
    monkeypatch.setenv("EASYRSA_CURVE", "prime256v1")
    monkeypatch.setenv("EASYRSA_DIGEST", "sha256")
    calls = []

    def run(cmd, **kwargs):
        calls.append((cmd, kwargs["env"]))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", run)
    wrapper = EasyRSAWrapper("/fake/easyrsa", str(tmp_path / "pki"))
    wrapper.build_ca()
    wrapper.gen_req("server")
    wrapper.gen_req("alice", passphrase="secret")
    wrapper.sign_req("client", "alice")
    wrapper.gen_crl()
    wrapper.renew("alice")
    assert len(calls) == 6
    for _, env in calls:
        assert env["EASYRSA_ALGO"] == "ec"
        assert env["EASYRSA_CURVE"] == "secp384r1"
        assert env["EASYRSA_DIGEST"] == "sha384"
    assert calls[2][1]["NICEVPN_EASYRSA_PASSOUT"] == "secret"


def test_new_server_config_uses_ecdh_without_dh_file():
    template = Path(__file__).resolve().parents[2] / "app/templates/openvpn/server.conf.in"
    lines = template.read_text(encoding="utf-8").splitlines()
    assert [line for line in lines if line.startswith("dh ")] == ["dh none"]


def test_preflight_generates_real_ecc_certificate(tmp_path, monkeypatch):
    if not shutil.which("openssl"):
        pytest.skip("OpenSSL is not installed")
    real_run = upgrade._run

    def run(cmd, **kwargs):
        if cmd[0] == "/fake/openvpn":
            Path(cmd[-1]).write_text("test tls-crypt-v2 key", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(upgrade, "_run", run)
    monkeypatch.setattr(upgrade, "load_config", lambda: {"pki_dir": str(tmp_path / "pki")})
    profile = upgrade._generate_ephemeral_client_profile("/fake/openvpn", tmp_path)
    assert profile.is_file()
    _assert_ecc_certificate(tmp_path / "client.crt")


def test_real_easyrsa_generates_ecc_chain(tmp_path):
    binary = shutil.which("easyrsa") or "/usr/share/easy-rsa/easyrsa"
    if not Path(binary).is_file():
        pytest.skip("EasyRSA is not installed")
    pki = tmp_path / "pki"
    wrapper = EasyRSAWrapper(binary, str(pki))
    wrapper.init_pki()
    wrapper.build_ca()
    for cn, role in (("server", "server"), ("alice", "client")):
        wrapper.gen_req(cn)
        wrapper.sign_req(role, cn)
        _assert_ecc_certificate(pki / "issued" / f"{cn}.crt")
    _assert_ecc_certificate(pki / "ca.crt")
    crl = x509.load_pem_x509_crl(Path(wrapper.gen_crl()).read_bytes())
    assert crl.signature_hash_algorithm.name == "sha384"
    assert not (pki / "dh.pem").exists()
