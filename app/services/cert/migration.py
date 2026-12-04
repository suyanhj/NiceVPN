"""Offline certificate migration using NiceVPN's verified full-backup format.

Only the staged copy is mutated. A fresh migration package may be restored in
the same maintenance window; never restore a stale snapshot over newer data.
"""
from __future__ import annotations

from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.core.constants import BACKUPS_DIR, VPN_CERT_CURVE, VPN_CERT_DIGEST
from app.services.backup import full_backup as backup
from app.services.cert.crypto_inspector import (
    cn, describe, index_rows, inline_block, read_cert, replace_inline_block,
    role, scan_pki, serial, serial_equal,
)
from app.services.easyrsa.wrapper import EasyRSAWrapper
from app.storage.sqlite_store import SqliteStore


def _safe_name(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@-]*", name)) and name != "ca"


def make_plan(report: dict, *, names: list[str], all_certs: bool, include_ca: bool) -> dict:
    if include_ca and not all_certs:
        raise ValueError("--include-ca 必须与 --all 同时使用")
    if all_certs and names:
        raise ValueError("--all 与 --name 不能同时使用")
    if not all_certs and not names:
        raise ValueError("请指定 --all 或 --name")
    rotate_ca = include_ca and not (report["ca"]["target_key"] and report["ca"]["target_digest"])
    known = {item["name"]: item for item in report["certificates"]}
    if set(names) - known.keys():
        raise ValueError("指定证书不存在")
    selected = list(known) if all_certs else list(dict.fromkeys(names))
    targets, blocked, skipped = [], [], []
    for name in selected:
        item = known[name]
        if item.get("status") in {"R", "E"}:
            skipped.append(name)
        elif (item.get("status") != "V" or item.get("role") not in {"server", "client"}
              or item.get("cn") != name or not _safe_name(name)):
            blocked.append(name)
        elif rotate_ca or not item["target_key"] or not item["target_digest"]:
            targets.append(name)
        else:
            skipped.append(name)
    return {"targets": targets, "blocked": blocked, "skipped": skipped,
            "include_ca": rotate_ca, "ca_algorithm": report["ca"]["algorithm"],
            "old_certificates_revoked_on_cutover": bool(targets) and not rotate_ca,
            "all_clients_must_update_on_cutover": rotate_ca}


def _public_bytes(key) -> bytes:
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _fingerprint(cert: x509.Certificate) -> bytes:
    return cert.fingerprint(hashes.SHA256())


def _key_password(path: Path, cert: x509.Certificate, protected: bool, password_reader) -> str | None:
    raw = path.read_bytes()
    password = None
    try:
        key = serialization.load_pem_private_key(raw, password=None)
        if protected:
            raise ValueError("记录要求加密私钥，但当前私钥未加密")
    except TypeError:
        password = password_reader(f"{cn(cert)} 私钥密码（保留原密码）: ")
        if not password:
            raise ValueError("加密私钥必须提供原密码")
        key = serialization.load_pem_private_key(raw, password=password.encode())
    if _public_bytes(key.public_key()) != _public_bytes(cert.public_key()):
        raise ValueError(f"{cn(cert)} 私钥与证书不匹配")
    return password


def _verify_new(pki: Path, name: str, old: x509.Certificate, password: str | None) -> x509.Certificate:
    cert = read_cert(pki / "issued" / f"{name}.crt")
    ca = read_cert(pki / "ca.crt")
    cert.verify_directly_issued_by(ca)
    key = serialization.load_pem_private_key(
        (pki / "private" / f"{name}.key").read_bytes(),
        password=password.encode() if password else None,
    )
    if (cn(cert) != cn(old) or role(cert) != role(old) or
        not isinstance(cert.public_key(), ec.EllipticCurvePublicKey) or
        cert.public_key().curve.name != VPN_CERT_CURVE or
        cert.signature_hash_algorithm.name != VPN_CERT_DIGEST or
        _public_bytes(key.public_key()) != _public_bytes(cert.public_key()) or
        _public_bytes(cert.public_key()) == _public_bytes(old.public_key()) or
        cert.serial_number == old.serial_number or
        not cert.not_valid_before_utc <= datetime.now(timezone.utc) < cert.not_valid_after_utc):
        raise ValueError(f"{name} 新证书验证失败")
    return cert


def migrate_payload(payload: Path, *, names: list[str], all_certs: bool,
                    include_ca: bool, password_reader=getpass.getpass) -> dict:
    """Mutate an extracted backup only, never a live PKI."""
    cfg = json.loads((payload / "app/config.json").read_text(encoding="utf-8"))
    vpn = payload / "openvpn"
    pki = vpn / "pki"
    profiles = vpn / "mgmt/ovpn"
    report = scan_pki(pki, profiles)
    plan = make_plan(report, names=names, all_certs=all_certs, include_ca=include_ca)
    if plan["blocked"]:
        raise ValueError("证书状态/用途/CN 异常: " + ", ".join(plan["blocked"]))
    include_ca = plan["include_ca"]
    if not plan["targets"] and not include_ca:
        return plan
    store = SqliteStore(payload / "app/nicevpn.db")
    users = {u["username"]: u for u in store.list_users()}
    old_ca = read_cert(pki / "ca.crt")
    old_ca.verify_directly_issued_by(old_ca)
    if role(old_ca) != "ca":
        raise ValueError("PKI CA 无效")
    targets = plan["targets"]
    # Refuse untracked valid certificates, duplicates, and unsupported custom client paths.
    rows = index_rows(pki)
    valid_serials = [r["serial"] for r in rows if r["status"] == "V"]
    if include_ca:
        mapped = [c["serial"] for c in report["certificates"] if c.get("status") == "V"]
        if (len(valid_serials) != len(mapped) or
            any(not any(serial_equal(s, t) for t in mapped) for s in valid_serials)):
            raise ValueError("CA 迁移发现未纳管的有效证书，拒绝切换")
        if set(users) - set(targets):
            raise ValueError("CA 迁移存在无有效证书的用户，请先处理")
        if set(p.stem for p in profiles.glob("*.ovpn")) - set(targets):
            raise ValueError("CA 迁移发现未纳管 OVPN，请先处理")
    prepared = {}
    for name in targets:
        old = read_cert(pki / "issued" / f"{name}.crt")
        old.verify_directly_issued_by(old_ca)
        same_cn = [r for r in rows if r["status"] == "V" and
                   r["subject"].split("/")[-1] == f"CN={name}"]
        if len(same_cn) != 1 or not serial_equal(same_cn[0]["serial"], serial(old)):
            raise ValueError(f"{name} 存在多个有效证书或索引不一致")
        user = users.get(name)
        if role(old) == "client" and user is None:
            raise ValueError(f"{name} 不是已纳管 VPN 用户/对端")
        if role(old) == "server" and user is not None:
            raise ValueError(f"{name} 服务端与客户端重名")
        path = pki / "private" / f"{name}.key"
        password = _key_password(path, old, bool(user and user.get("password_enabled")), password_reader)
        profile = None
        if user:
            expected = Path(str(cfg.get("openvpn_conf_dir") or "/etc/openvpn")) / "mgmt/ovpn" / f"{name}.ovpn"
            if Path(str(user.get("ovpn_file_path") or "")) != expected:
                raise ValueError(f"{name} 使用非标准 OVPN 路径")
            if user.get("cert_serial") and not serial_equal(user["cert_serial"], serial(old)):
                raise ValueError(f"{name} 数据库证书序列号不一致")
            profile = (profiles / f"{name}.ovpn").read_text(encoding="utf-8")
            for block, cert in (("cert", old), ("ca", old_ca)):
                embedded = x509.load_pem_x509_certificate(inline_block(profile, block).encode())
                if _fingerprint(embedded) != _fingerprint(cert):
                    raise ValueError(f"{name} OVPN {block} 与 PKI 不一致")
            inline_key = serialization.load_pem_private_key(
                inline_block(profile, "key").encode(), password=password.encode() if password else None)
            if _public_bytes(inline_key.public_key()) != _public_bytes(old.public_key()):
                raise ValueError(f"{name} OVPN 私钥与 PKI 不一致")
            inline_block(profile, "tls-crypt-v2")
        prepared[name] = (old, password, profile)

    wrapper = EasyRSAWrapper(cfg["easyrsa_dir"], str(pki))
    if include_ca:
        # Old root/index are retained in the original verified backup.
        # Preserve non-certificate symmetric keys and existing DH compatibility file.
        if old_ca.subject != x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, cn(old_ca))]):
            raise ValueError("自定义 CA DN 需人工迁移，拒绝修改名称")
        # NiceVPN creates an unencrypted CA. Do not downgrade an imported encrypted CA.
        ca_raw = (pki / "private/ca.key").read_bytes()
        try:
            ca_key = serialization.load_pem_private_key(ca_raw, password=None)
        except TypeError as exc:
            raise ValueError("受密码保护的 CA 暂不支持自动迁移") from exc
        if _public_bytes(ca_key.public_key()) != _public_bytes(old_ca.public_key()):
            raise ValueError("CA 私钥与证书不匹配")
        old_pki = vpn / ".old-pki"
        pki.rename(old_pki)
        wrapper.init_pki()
        wrapper.build_ca(common_name=cn(old_ca))
        new_ca = read_cert(pki / "ca.crt")
        new_ca.verify_directly_issued_by(new_ca)
        if (not describe(new_ca)["target_key"] or not describe(new_ca)["target_digest"]
            or role(new_ca) != "ca" or cn(new_ca) != cn(old_ca)):
            raise ValueError("新 CA 验证失败")
        for item in ("tc2-clients", "dh.pem"):
            src = old_pki / item
            if src.is_dir():
                shutil.copytree(src, pki / item)
            elif src.is_file():
                shutil.copy2(src, pki / item)
        shutil.rmtree(old_pki)

    revoked = []
    for name, (old, password, profile) in prepared.items():
        if not include_ca:
            wrapper.revoke(name)
            revoked.append(old.serial_number)
            for path in (pki / "private" / f"{name}.key", pki / "reqs" / f"{name}.req",
                         pki / "issued" / f"{name}.crt"):
                path.unlink(missing_ok=True)
        wrapper.gen_req(name, passphrase=password)
        wrapper.sign_req(role(old), name)
        new = _verify_new(pki, name, old, password)
        if profile is not None:
            for block, path in (("ca", pki / "ca.crt"),
                                ("cert", pki / "issued" / f"{name}.crt"),
                                ("key", pki / "private" / f"{name}.key")):
                profile = replace_inline_block(profile, block, path.read_text(encoding="utf-8"))
            dest = profiles / f"{name}.ovpn"
            dest.write_text(profile, encoding="utf-8")
            dest.chmod(0o600)
            user = dict(users[name])
            user["cert_serial"] = serial(new)
            user["updated_at"] = datetime.now(timezone.utc).isoformat()
            store.upsert_user(user)
    crl = x509.load_pem_x509_crl(Path(wrapper.gen_crl()).read_bytes())
    ca = read_cert(pki / "ca.crt")
    if (crl.signature_hash_algorithm.name != VPN_CERT_DIGEST or
        not crl.is_signature_valid(ca.public_key())) or any(
        crl.get_revoked_certificate_by_serial_number(s) is None for s in revoked
    ):
        raise ValueError("CRL 验证失败")
    return plan


def require_maintenance() -> None:
    """Fail closed unless known managed systemd services are stopped."""
    from app.services.openvpn.instance import iter_all_openvpn_instance_names
    units = ["openvpn-mgmt.service"] + [
        f"openvpn-server@{name}.service" for name in iter_all_openvpn_instance_names()
    ]
    for unit in units:
        result = subprocess.run(["systemctl", "show", "--property=ActiveState", "--value", unit],
                                capture_output=True, text=True, check=True)
        if result.stdout.strip() != "inactive":
            raise RuntimeError(f"请先停止 {unit}，当前状态 {result.stdout.strip()}")


def prepare_migration(*, names: list[str], all_certs: bool, include_ca: bool, apply: bool = False) -> dict:
    require_maintenance()
    source = backup.create_full_backup(label="pre-ecc-migration")
    target = Path(BACKUPS_DIR) / f"nicevpn-ecc-migration-{uuid4().hex}.tar.gz"
    with tempfile.TemporaryDirectory(prefix=".ecc-migration-", dir=BACKUPS_DIR) as tmp:
        root = Path(tmp)
        backup._safe_extract(source, root)
        backup._validate_restore_payload(root)
        payload = root / "payload"
        result = migrate_payload(payload, names=names, all_certs=all_certs, include_ca=include_ca)
        # Checkpoint staged SQLite via existing backup utility before archiving.
        db = payload / "app/nicevpn.db"
        snapshot = root / "db.snapshot"
        backup._sqlite_snapshot(db, snapshot)
        os.replace(snapshot, db)
        for suffix in ("-wal", "-shm"):
            Path(str(db) + suffix).unlink(missing_ok=True)
        cfg = json.loads((payload / "app/config.json").read_text(encoding="utf-8"))
        (root / "manifest.json").write_text(
            json.dumps(backup._manifest_for(payload, config=cfg), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        backup._validate_restore_payload(root)
        try:
            with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
                with tarfile.open(fileobj=out, mode="w:gz") as tar:
                    tar.add(root / "manifest.json", arcname="manifest.json")
                    tar.add(payload, arcname="payload")
            backup.inspect_full_backup(target)
        except Exception:
            target.unlink(missing_ok=True)
            raise
    result.update({"source_backup": str(source), "migration_backup": str(target), "applied": False})
    if apply:
        require_maintenance()
        try:
            backup.restore_full_backup(target)
        except Exception as exc:
            raise RuntimeError(f"恢复迁移包失败；保持服务停止，使用原备份恢复: {source}") from exc
        result["applied"] = True
    return result
