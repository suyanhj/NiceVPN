"""EasyRSA subprocess 封装 — 所有证书操作通过此模块委托给 EasyRSA 官方脚本"""
# -*- coding: utf-8 -*-
import logging
import os
import subprocess
from pathlib import Path

from app.core.constants import (
    EASYRSA_CA_EXPIRE_DAYS,
    EASYRSA_CERT_EXPIRE_DAYS,
    VPN_CERT_CURVE,
    VPN_CERT_DIGEST,
)

logger = logging.getLogger(__name__)

def inspect_easyrsa_pki(pki_dir: str) -> dict[str, object]:
    """检查 EasyRSA PKI 状态，不读取或输出任何私钥内容。"""
    raw = str(pki_dir or "").strip()
    if not raw:
        return {
            "path": "",
            "state": "missing",
            "ready": False,
            "missing": ["ca.crt", "private/ca.key", "index.txt", "serial"],
        }

    pki = Path(raw)
    required = {
        "ca.crt": pki / "ca.crt",
        "private/ca.key": pki / "private" / "ca.key",
        "index.txt": pki / "index.txt",
        "serial": pki / "serial",
    }
    present = {name: path.is_file() for name, path in required.items()}
    ready = all(present.values())

    try:
        has_content = pki.is_dir() and any(pki.iterdir())
    except OSError:
        has_content = True

    if ready:
        state = "ready"
    elif present["ca.crt"] or present["private/ca.key"]:
        # CA 证书或私钥只存在一侧，或 CA 已存在但 EasyRSA 索引缺失。
        # 这种状态禁止自动覆盖，避免破坏原有证书体系。
        state = "partial"
    elif has_content:
        # 常见于 init-pki 已执行、但 build-ca 尚未完成的中断现场。
        state = "initialized"
    else:
        state = "missing"

    return {
        "path": str(pki),
        "state": state,
        "ready": ready,
        "missing": [name for name, exists in present.items() if not exists],
    }


def find_existing_easyrsa_pki(openvpn_conf_dir: str = "/etc/openvpn") -> str | None:
    """在 OpenVPN 常见目录布局中寻找可安全复用的完整 EasyRSA PKI。"""
    base = Path(str(openvpn_conf_dir or "/etc/openvpn").strip())
    candidates = [
        base / "pki",
        base / "easy-rsa" / "pki",
        base / "easyrsa" / "pki",
        base / "server" / "pki",
        base / "server" / "easy-rsa" / "pki",
        base / "server" / "easyrsa" / "pki",
    ]
    if base.is_dir():
        for pattern in ("easy-rsa*/pki", "server/easy-rsa*/pki"):
            candidates.extend(sorted(base.glob(pattern)))

    seen: set[str] = set()
    for candidate in candidates:
        key = str(candidate)
        if key in seen:
            continue
        seen.add(key)
        if inspect_easyrsa_pki(key)["state"] == "ready":
            return key
    return None


class EasyRSAWrapper:
    """
    封装 EasyRSA 命令行操作。
    所有调用通过 subprocess.run 执行，参数不通过命令行明文传递密码。
    """

    def __init__(self, easyrsa_bin: str, pki_dir: str):
        """
        初始化 EasyRSA 封装。

        Args:
            easyrsa_bin: easyrsa 脚本的绝对路径
            pki_dir: PKI 目录路径（存放 CA、证书、密钥）
        """
        self.easyrsa_bin = str(easyrsa_bin or "").strip()
        self.pki_dir = str(pki_dir or "").strip()

    def _run(self, args: list[str], env_extra: dict | None = None,
             stdin_text: str | None = None) -> subprocess.CompletedProcess:
        """
        执行 EasyRSA 命令的统一入口。
        通过 EASYRSA_PKI 环境变量指定 PKI 目录。
        密码短语通过 stdin 传递，不使用命令行参数。
        """
        env = os.environ.copy()
        env["EASYRSA_PKI"] = self.pki_dir
        # 禁用交互式确认提示
        env["EASYRSA_BATCH"] = "1"
        # 覆盖 vars 默认（约 825 天叶子）；与 constants 中 EASYRSA_*_EXPIRE_DAYS 一致
        env["EASYRSA_CERT_EXPIRE"] = str(EASYRSA_CERT_EXPIRE_DAYS)
        env["EASYRSA_CA_EXPIRE"] = str(EASYRSA_CA_EXPIRE_DAYS)
        if env_extra:
            env.update(env_extra)
        # 显式覆盖 EasyRSA vars 和父进程环境，禁止新密钥静默回退至 RSA。
        env["EASYRSA_ALGO"] = "ec"
        env["EASYRSA_CURVE"] = VPN_CERT_CURVE
        env["EASYRSA_DIGEST"] = VPN_CERT_DIGEST

        cmd = [self.easyrsa_bin] + [str(a) for a in args]
        logger.info("执行 EasyRSA 命令: %s", " ".join(cmd))
        result = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            input=stdin_text,
        )
        logger.info("EasyRSA 命令执行完成: %s, returncode=%s", " ".join(cmd), result.returncode)
        if result.returncode != 0:
            raise EasyRSAError(
                f"EasyRSA 命令执行失败: {' '.join(cmd)}\n"
                f"退出码: {result.returncode}\n"
                f"标准错误: {result.stderr}"
            )
        return result

    def inspect_pki(self) -> dict[str, object]:
        """返回当前 PKI 的可复用状态。"""
        return inspect_easyrsa_pki(self.pki_dir)

    def init_pki(self) -> bool:
        """初始化 PKI 目录结构；已有结构时保持幂等，不覆盖原数据。"""
        state = self.inspect_pki()
        if state["state"] in {"ready", "initialized"}:
            logger.info(
                "跳过 init-pki，检测到已有 PKI 结构: state=%s, pki_dir=%s",
                state["state"],
                self.pki_dir,
            )
            return True
        if state["state"] == "partial":
            missing = ", ".join(state["missing"])
            raise EasyRSAError(
                f"检测到不完整的 EasyRSA PKI，拒绝覆盖: {self.pki_dir}; "
                f"缺失: {missing}"
            )
        self._run(["init-pki"])
        return True

    def build_ca(self, common_name: str | None = None) -> bool:
        """
        构建 CA 证书；已有完整 CA 时直接复用。
        密码短语通过环境变量 EASYRSA_PASSIN 传递。
        """
        state = self.inspect_pki()
        if state["state"] == "ready":
            logger.info("检测到现有 CA，跳过 build-ca: pki_dir=%s", self.pki_dir)
            return True
        if state["state"] == "partial":
            missing = ", ".join(state["missing"])
            raise EasyRSAError(
                f"检测到不完整的 EasyRSA CA，拒绝覆盖: {self.pki_dir}; "
                f"缺失: {missing}"
            )
        logger.info("开始生成无密码 CA: pki_dir=%s", self.pki_dir)
        if common_name:
            self._run(["build-ca", "nopass"], env_extra={"EASYRSA_REQ_CN": common_name})
        else:
            self._run(["build-ca", "nopass"])
        return True

    def gen_req(self, cn: str, passphrase: str | None = None) -> bool:
        """为指定 CN 生成证书请求，并按需用口令加密客户端私钥。

        EasyRSA 的 gen-req 默认生成加密私钥；无口令时显式使用
        nopass。有口令时通过 EASYRSA_PASSOUT=env:... 传给 OpenSSL，
        不把口令写入命令行、日志或 NiceVPN 持久化存储。
        """
        secret = str(passphrase or "")
        if not secret:
            self._run(["gen-req", cn, "nopass"])
            return True

        self._run(
            ["gen-req", cn],
            env_extra={
                "EASYRSA_PASSOUT": "env:NICEVPN_EASYRSA_PASSOUT",
                "NICEVPN_EASYRSA_PASSOUT": secret,
            },
        )
        return True

    def sign_req(self, req_type: str, cn: str) -> bool:
        """
        签署证书请求。

        Args:
            req_type: 'server' 或 'client'
            cn: 证书通用名称
        """
        self._run(["sign-req", req_type, cn])
        return True

    def gen_crl(self) -> str:
        """
        生成/更新证书吊销列表。
        返回 CRL 文件路径。
        """
        self._run(["gen-crl"])
        return str(Path(self.pki_dir) / "crl.pem")

    def revoke(self, cn: str) -> bool:
        """吊销指定 CN 的证书"""
        self._run(["revoke", cn])
        return True

    def renew(self, cn: str) -> bool:
        """续签证书（新版 EasyRSA 保留原私钥；更换算法须单独换发）。"""
        self._run(["renew", cn, "nopass"])
        return True

    def gen_tls_crypt_v2_server(self, output_path: str | None = None) -> str:
        """
        生成 tls-crypt-v2 服务端主密钥。
        返回生成的密钥文件路径。
        """
        if output_path is None:
            output_path = str(Path(self.pki_dir).parent / "tc2-server.key")
        # 使用 openvpn 命令生成 tls-crypt-v2 密钥
        subprocess.run(
            [_resolve_openvpn_bin(), "--genkey", "tls-crypt-v2-server", output_path],
            check=True, capture_output=True, text=True
        )
        return output_path

    def gen_tls_crypt_v2_client(self, cn: str, server_key: str,
                                 output_path: str | None = None) -> str:
        """
        为指定客户端生成唯一的 tls-crypt-v2 客户端密钥。

        Args:
            cn: 客户端通用名称
            server_key: 服务端 tls-crypt-v2 主密钥路径
            output_path: 输出路径，默认存放在 PKI 目录下

        返回生成的客户端密钥文件路径。
        """
        if output_path is None:
            output_dir = Path(self.pki_dir) / "tc2-clients"
            output_dir.mkdir(parents=True, exist_ok=True)
            output_path = str(output_dir / f"{cn}.key")

        subprocess.run(
            [_resolve_openvpn_bin(), "--tls-crypt-v2", server_key,
             "--genkey", "tls-crypt-v2-client", output_path],
            check=True, capture_output=True, text=True
        )
        return output_path

    def get_cert_info(self, cn: str) -> dict | None:
        """
        从 PKI 的 index.txt 中查询指定 CN 的证书信息。

        返回 dict: serial, status(V/R/E), expires_at, revoked_at
        或 None（未找到）。
        """
        index_file = Path(self.pki_dir) / "index.txt"
        if not index_file.exists():
            return None

        # 同名换发后 index 可能包含多条历史记录，优先当前 issued 证书的序列号。
        from app.services.cert.crypto_inspector import read_cert, serial_equal, serial
        current_serial = None
        try:
            current_serial = serial(read_cert(Path(self.pki_dir) / "issued" / f"{cn}.crt"))
        except (OSError, ValueError):
            pass
        lines = index_file.read_text(encoding="utf-8").splitlines()
        matching = [line for line in lines if len(line.split("\t")) >= 6
                    and line.split("\t")[-1].split("/")[-1] == f"CN={cn}"]
        matching.reverse()
        if current_serial:
            matching.sort(key=lambda line: not serial_equal(line.split("\t")[3], current_serial))
        for line in matching:
            # index.txt 格式: Status\tExpiry\t[RevocationDate]\tSerial\tunknown\tCN_DN
            parts = line.split("\t")
            if len(parts) >= 6:
                status_char = parts[0]
                return {
                    "serial": parts[3],
                    "status": {"V": "valid", "R": "revoked", "E": "expired"}.get(status_char, "unknown"),
                    "expires_at": parts[1],
                    "revoked_at": parts[2] if status_char == "R" else None,
                    "common_name": cn,
                }
        return None


class EasyRSAError(Exception):
    """EasyRSA 操作异常"""
    pass


def _resolve_openvpn_bin() -> str:
    """复用安装检测器解析稳定 OpenVPN 入口，避免落到旧版本真实目录。"""
    from app.services.openvpn.detector import detect_openvpn

    detected = detect_openvpn()
    binary = str(detected.get("path") or "").strip()
    if binary and Path(binary).is_file():
        return binary
    raise FileNotFoundError("未找到 OpenVPN 可执行文件，请先完成 OpenVPN 安装")
