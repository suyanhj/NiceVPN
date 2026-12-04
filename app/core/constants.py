# -*- coding: utf-8 -*-
"""全局常量定义"""
from pathlib import Path

# 项目根目录（相对于 main.py 运行位置）
BASE_DIR = Path(__file__).resolve().parent.parent.parent

# ---------- OpenVPN 运行时数据（与系统配置区一致，在 /etc/openvpn）----------
OPENVPN_ETC_DIR = Path("/etc/openvpn")
OPENVPN_SERVER_CONF_DIR = OPENVPN_ETC_DIR / "server"
OPENVPN_CLIENT_CONF_DIR = OPENVPN_ETC_DIR / "client"
OPENVPN_MGMT_DIR = OPENVPN_ETC_DIR / "mgmt"
# CCD、设备绑定、守护进程日志等由 OpenVPN/nobody 或 client-connect 直接操作
CCD_DIR = OPENVPN_ETC_DIR / "ccd"
DEVICE_BINDINGS_DIR = OPENVPN_MGMT_DIR / "device_bindings"
# client-connect 脚本读取，一行：weak_log | weak_fingerprint | strict_hwaddr（weak 见 device-bind.sh 头注释）
DEVICE_BIND_MODE_FILE = OPENVPN_MGMT_DIR / "device_bind_mode"
DEVICE_BIND_EXEMPTIONS_FILE = OPENVPN_MGMT_DIR / "device_bind_exemptions.json"
# NiceVPN 最近一次安装入口记录的 OpenVPN 安装模式（package/source/custom）。
OPENVPN_INSTALL_MODE_FILE = OPENVPN_MGMT_DIR / "openvpn-install-mode"
# 客户端 .ovpn 成品（非管理端 JSON，与 OpenVPN 分发物同属系统区）
OVPN_PROFILES_DIR = OPENVPN_MGMT_DIR / "ovpn"
# 经 SSH 下发到对端主机上的客户端配置固定路径（官方 openvpn-client@client.service 默认读取）
PEER_REMOTE_CLIENT_OVPN_PATH = "/etc/openvpn/client/client.conf"
OPENVPN_LOG_ROOT = OPENVPN_ETC_DIR / "log"
OPENVPN_DAEMON_LOG_DIR = OPENVPN_LOG_ROOT
# 设备绑定审计日志：由 device-bind.sh 的 log() 追加写入；部署时 script_sync 把该路径写入脚本的 BIND_LOG
DEVICE_BIND_LOG_FILE = OPENVPN_LOG_ROOT / "openvpn-device-bind.log"
# VPN 会话审计 JSONL：client-connect/client-disconnect 钩子写入，供 Fluent Bit 采集到 VictoriaLogs
VPN_SESSION_AUDIT_LOG_FILE = OPENVPN_LOG_ROOT / "openvpn-session-audit.jsonl"
# VPN 连接审计 JSONL：conntrack -E 监听器写入，供 Fluent Bit 采集到 VictoriaLogs
VPN_CONNECTION_AUDIT_LOG_FILE = OPENVPN_LOG_ROOT / "openvpn-connection-audit.jsonl"

# ---------- 管理端应用数据（Python 进程读写，放项目 data/）----------
DATA_DIR = BASE_DIR / "data"
# NiceVPN 结构化管理元数据 SQLite（Users / Groups / Peers / Center Firewall Rules）
SQLITE_DB_FILE = DATA_DIR / "nicevpn.db"
# 旧版本 JSON 目录；仅用于一次性迁移/兼容旧分发物，迁移后运行时不再读取
USERS_DIR = DATA_DIR / "users"
GROUPS_DIR = DATA_DIR / "groups"
FIREWALL_DIR = DATA_DIR / "firewall"
# 远端 filter 用户链工作副本与同步状态（与 SSH 拉取/写回配合）
REMOTE_PEER_CHAINS_DIR = DATA_DIR / "remote_peer_chains"
# 旧版对端站点 JSON 目录；仅供 JSON -> SQLite 启动迁移读取。
PEERS_DIR = DATA_DIR / "peers"
DOWNLOAD_LINKS_DIR = DATA_DIR / "download_links"
# API 批量创建用户时生成的 zip 包（一次性下载令牌指向此目录下的文件）
DOWNLOAD_BUNDLES_DIR = DATA_DIR / "download_bundles"
AUDIT_DIR = DATA_DIR / "audit"
LOGS_DIR = DATA_DIR / "logs"
# SSO 认证事件：独立于系统设置页和 SQLite，文件仅在服务端读取
SSO_AUTH_AUDIT_LOG_FILE = LOGS_DIR / "sso-auth.jsonl"
OPENVPN_UPGRADE_LOG_FILE = LOGS_DIR / "openvpn-upgrade.log"
ALERTS_FILE = DATA_DIR / "alerts.json"
CONFIG_FILE = BASE_DIR / "config.yml"
# Web 管理的系统持久化设置：保持旧版数据位置和 JSON 格式。
RUNTIME_CONFIG_FILE = DATA_DIR / "config.json"
LEGACY_CONFIG_FILE = RUNTIME_CONFIG_FILE
ADMIN_INITIAL_PASSWORD_FILE = DATA_DIR / "admin_initial_password"
# 管理后台登录会话签名密钥，与管理员密码哈希分离并仅由服务进程读取
ADMIN_SESSION_SECRET_FILE = DATA_DIR / "admin_session_secret"
SSO_PROVIDER_MASTER_KEY_FILE = DATA_DIR / "sso_provider_master.key"
# 公网 VPN 管理 API（HTTP Basic）凭据 JSON：{"username":"vpn","password":"…"}，仅首次创建
API_BASIC_CREDENTIALS_FILE = DATA_DIR / "api_basic_credentials.json"

# 备份目录
BACKUPS_DIR = BASE_DIR / "backups"

# 脚本目录
SCRIPTS_DIR = BASE_DIR / "app" / "scripts"


def ensure_openvpn_runtime_dirs() -> None:
    """创建 /etc/openvpn 下运行时目录树（Linux 部署必需）。"""
    for p in (
        OPENVPN_ETC_DIR,
        OPENVPN_SERVER_CONF_DIR,
        CCD_DIR,
        OPENVPN_MGMT_DIR,
        DEVICE_BINDINGS_DIR,
        OVPN_PROFILES_DIR,
        OPENVPN_LOG_ROOT,
        OPENVPN_DAEMON_LOG_DIR,
        OPENVPN_ETC_DIR / "scripts",
    ):
        p.mkdir(parents=True, exist_ok=True)


# EasyRSA 标准搜索路径列表（按优先级排序）
EASYRSA_SEARCH_PATHS = [
    "/opt/ezrsa/current/easyrsa",
    "/opt/openvpn/current/share/easy-rsa/easyrsa",
    "/opt/openvpn/current/share/easy-rsa/3/easyrsa",
    "/usr/share/easy-rsa/easyrsa",
    "/usr/share/easy-rsa/3/easyrsa",
    "/usr/share/easy-rsa/3.0/easyrsa",
    "/usr/local/share/easy-rsa/easyrsa",
]

# 新建 VPN 证书的统一密码学策略（EasyRSA / OpenSSL 升级预检）
VPN_CERT_CURVE = "secp384r1"
VPN_CERT_DIGEST = "sha384"

# Easy-RSA 证书有效期（天），由 EasyRSAWrapper 注入 EASYRSA_* 环境变量
# 官方默认叶子证书约 825 天；CA 默认约 8250 天。此处叶子约 10 年，CA 约 12 年（须晚于已签叶子失效日）
EASYRSA_CERT_EXPIRE_DAYS = 3650
EASYRSA_CA_EXPIRE_DAYS = 4380

# OpenVPN 标准搜索路径列表（按优先级排序）
OPENVPN_SEARCH_PATHS = [
    "/opt/openvpn/current/sbin/openvpn",
    "/opt/openvpn/current/bin/openvpn",
    "/usr/local/sbin/openvpn",
    "/usr/local/bin/openvpn",
    "/usr/sbin/openvpn",
    "/usr/bin/openvpn",
]

# OpenVPN 源码安装根目录与稳定版本入口。
OPENVPN_INSTALL_ROOT = "/opt/openvpn"
OPENVPN_INSTALL_PREFIX = "/opt/openvpn/current"
EASYRSA_INSTALL_DIR = "/opt/ezrsa"

# OpenVPN Management Interface 默认端口起始值
MGMT_PORT_START = 7505

# server.conf 中 max-clients 默认值（与 SystemConfig.max_clients 默认一致）
OPENVPN_DEFAULT_MAX_CLIENTS = 2048

# OpenVPN 最低要求版本
OPENVPN_MIN_VERSION = "2.7.0"

# 下载链接过期时间（秒）
DOWNLOAD_LINK_EXPIRE_SECONDS = 3600

# 证书到期告警提前天数
CERT_EXPIRY_WARN_DAYS = 7

# 运行日志、OpenVPN 日志、审计 JSONL 默认保留天数（超时删除或依赖轮转 backupCount）
LOG_RETENTION_DAYS = 7

# 服务状态检查间隔（秒）
SERVICE_CHECK_INTERVAL = 30

# 默认 Web UI 端口
DEFAULT_PORT = 8880
DEFAULT_HOST = "0.0.0.0"

# 独立公网 API 监听默认值；不要与管理端使用同一端口。
DEFAULT_API_PORT = 8881
DEFAULT_API_HOST = "0.0.0.0"
