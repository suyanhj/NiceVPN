# -*- coding: utf-8 -*-
"""对端站点手动部署说明：生成结构化执行手册与 Markdown 下载文本。"""
from __future__ import annotations

from pathlib import Path
from shlex import quote
from typing import Any

CLIENT_CONFIG_PATH = "/etc/openvpn/client/client.conf"
CLIENT_LOG_PATH = "/etc/openvpn/log/client.log"
CLIENT_STATUS_PATH = "/etc/openvpn/log/client-status.log"

_MANUAL_TEMPLATE_DIR = (
    Path(__file__).resolve().parents[2] / "templates" / "peer" / "manual"
)


def _render_manual_template(name: str, values: dict[str, object]) -> str:
    """读取独立手工部署模板并替换占位符。"""

    path = _MANUAL_TEMPLATE_DIR / name
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"无法读取对端手工部署模板: {path}") from exc
    for key, value in values.items():
        text = text.replace("{{" + key + "}}", str(value))
    unresolved = [
        token for token in (
            "{{BOUND_USERNAME}}",
            "{{CLIENT_CONFIG_PATH}}",
            "{{GLOBAL_SUBNET}}",
            "{{PEER_LAN_CIDRS}}",
            "{{FWD_COMMENT}}",
            "{{MASQ_COMMENT}}",
            "{{PEER_ID}}",
            "{{CLIENT_LOG_PATH}}",
            "{{CLIENT_STATUS_PATH}}",
            "{{PEER_NAME}}",
            "{{HIGHLIGHTS}}",
            "{{CIDRS_LINES}}",
            "{{STEPS}}",
        )
        if token in text
    ]
    if unresolved:
        raise RuntimeError(
            "对端手工部署模板存在未填充占位符: " + ", ".join(unresolved)
        )
    return text.rstrip("\n")


def build_peer_site_manual_context(
    *,
    peer_name: str,
    peer_id: str,
    bound_username: str,
    lan_cidrs: list[str],
    global_subnet: str,
    masquerade_on_peer: bool,
) -> dict[str, Any]:
    """根据对端元数据生成部署说明及可复制的基础命令。

    Args:
        peer_name: 对端展示名。
        peer_id: 对端 UUID，用于 iptables 注释和清理定位。
        bound_username: 绑定的 VPN 用户名，对应客户端证书 CN。
        lan_cidrs: 对端后方内网 CIDR 列表。
        global_subnet: 中心 VPN 全局地址池 CIDR。
        masquerade_on_peer: 是否展示 SNAT/MASQUERADE 推荐命令。

    Returns:
        包含 overview、highlights、steps、commands 的字典，用于生成 Markdown 和基础命令。
    """
    gs = (global_subnet or "").strip() or "0.0.0.0/0"
    cidrs = [str(c).strip() for c in lan_cidrs if str(c).strip()]
    peer_label = (peer_name or peer_id).strip() or peer_id
    fwd_comment = f"ovpn-mgmt-peer peer={peer_id} role=fwd-global"
    masq_comment = f"ovpn-mgmt-peer peer={peer_id} role=masq idx=0"
    template_values = {
        "BOUND_USERNAME": bound_username,
        "CLIENT_CONFIG_PATH": CLIENT_CONFIG_PATH,
        "GLOBAL_SUBNET": gs,
        "PEER_LAN_CIDRS": " ".join(quote(cidr) for cidr in cidrs),
        "FWD_COMMENT": fwd_comment,
        "MASQ_COMMENT": masq_comment,
        "PEER_ID": peer_id,
        "CLIENT_LOG_PATH": CLIENT_LOG_PATH,
    }
    prepare_cmd = _render_manual_template("prepare-client.sh.in", template_values)
    service_cmd = _render_manual_template("start-client.sh.in", template_values)
    firewall_cmd = _render_manual_template("forward-rule.sh.in", template_values)
    verify_cmd = _render_manual_template("verify.sh.in", template_values)
    steps: list[dict[str, Any]] = [
        {
            "title": "可选：安装源码编译依赖",
            "optional": True,
            "summary": "只有选择源码编译 OpenVPN 时才执行；脚本按 Debian/Ubuntu 与 RHEL/CentOS 自动选择包管理器，请使用 root 运行。",
            "command": _render_manual_template("prepare-build-deps.sh.in", template_values),
        },
        {
            "title": "可选：编译安装 OpenSSL 1.1.1k",
            "optional": True,
            "summary": "仅当系统 OpenSSL 低于 1.1.1 且无法使用发行版受支持版本时执行。1.1.1k 是历史兼容版本，生产环境优先使用仍受支持的系统 OpenSSL；安装到独立目录，不替换系统 OpenSSL。",
            "command": _render_manual_template("build-openssl.sh.in", template_values),
        },
        {
            "title": "可选：源码编译安装 OpenVPN 2.7.9",
            "optional": True,
            "summary": "发行版软件包版本不满足需求或需要固定版本时执行，安装到 /opt/openvpn/<version>-<hash> 独立版本目录，并通过 /opt/openvpn/current 软链接切换；禁用 DCO。若系统 OpenSSL 已满足 1.1.1+，可跳过上一项。",
            "command": _render_manual_template("build-openvpn.sh.in", template_values),
        },
        {
            "title": "准备客户端配置",
            "summary": f"将绑定用户 {bound_username} 的客户端配置放到固定路径，方便官方 systemd 模板读取。",
            "command": prepare_cmd,
        },
        {
            "title": "启动 OpenVPN 客户端",
            "summary": "优先使用发行版官方 openvpn-client@client.service；源码编译场景可改用 openvpn-client.service。",
            "command": service_cmd,
        },
        {
            "title": "放行对端 FORWARD",
            "summary": "允许中心 VPN 地址池进入对端后方网络，规则注释带 peer id，便于后续清理。",
            "command": firewall_cmd,
        },
    ]
    # if masquerade_on_peer:
    steps.append(
        {
            "title": "可选 SNAT 转换",
            "optional": True,
            "summary": "需要访问对端后方网络时，对端局域网内未配置静态路由时，必须配置 SNAT。",
            "command": _render_manual_template(
                "masquerade.sh.in",
                template_values,
            ),
        }
    )
    steps.append(
        {
            "title": "验证状态与规则",
            "summary": "确认客户端已连接、日志正常，并能看到带 peer id 的防火墙规则。",
            "command": verify_cmd,
        }
    )
    steps.extend([
        {
            "title": "可选：服务端局域网访问对端后方子网",
            "execution_host": "服务端",
            "optional": True,
            "summary": (
                "允许服务端 LAN 主动访问本站点 LAN。在服务端执行：先确认 IP 转发已开启、"
                "服务端 LAN（或云 VPC）已有指向 VPN 服务端的对端网段路由，"
                "服务端内核路由能够将对端网段送入 VPN 隧道，并已为绑定用户配置 iroute。"
                "非 DCO 模式下 iroute 不替代服务端内核路由；DCO 模式应核对 OpenVPN 创建的路由。"
                "只放行指定源、目标和接口的新连接，回包依赖 RELATED,ESTABLISHED 放行；"
                "若已有终止 DROP/REJECT 规则，须按现网策略调整规则位置。"
                "如果对端只允许 VPN 池源地址或没有服务端 LAN 回程路由，可按需启用示例中限定范围的 SNAT。"
                "若保留原始源地址，则对端也须允许该源网段并有正确回程路由。"
            ),
            "command": _render_manual_template("center-lan-to-peer.sh.in", template_values),
        },
        {
            "title": "可选：对端访问服务端局域网子网",
            "optional": True,
            "summary": (
                "在对端节点执行，为服务端 LAN 添加经 VPN 隧道的路由（已有正确路由则跳过）。"
                "还需在中心防火墙允许对应源访问服务端 LAN，并保证回程路由或按现网策略配置 SNAT。"
                "若需让对端后方 LAN 的其他主机访问，还须让其网关指向对端 VPN 节点、启用 IP 转发并放行相应流量。"
                "手动添加的路由可能在重连或重启后消失，长期使用应持久化或由 OpenVPN 推送。"
            ),
            "command": _render_manual_template("peer-lan-to-center.sh.in", template_values),
        },
    ])
    for step in steps:
        # 标题同时用于 Web 手册和 Markdown 下载，确保复制单个步骤时也能辨认执行位置。
        step["execution_host"] = step.get("execution_host", "对端节点")
        step["title"] = f"【{step['execution_host']}】{step['title']}"

    commands = [
        str(step["command"])
        for step in steps
        if step.get("command") and not step.get("optional")
    ]
    return {
        "overview": {
            "peer_name": peer_label,
            "peer_id": peer_id,
            "bound_username": bound_username,
            "lan_cidrs": cidrs,
            "global_subnet": gs,
            "client_config_path": CLIENT_CONFIG_PATH,
            "client_log_path": CLIENT_LOG_PATH,
            "client_status_path": CLIENT_STATUS_PATH,
        },
        "highlights": [
            f"客户端配置固定放在 {CLIENT_CONFIG_PATH}。",
            "CIDR、CCD 或 mesh 策略变更后，需要重连 OpenVPN 客户端。",
            "firewalld active 时可能覆盖 iptables 规则，需按现网策略核对。",
            "每个步骤均标识执行位置：服务端是 OpenVPN 中心 VPN 网关，对端节点是运行 OpenVPN 客户端的远端网关；可选步骤不包含在基础命令批量复制中。",
            "访问方向：仅启用服务端访问选项，可实现服务端 LAN → 对端 LAN；仅启用对端访问选项，可实现对端 → 服务端 LAN；两项按需启用并满足转发、回程路由及防火墙条件时，可双向互通。单向指只允许一侧发起新连接，回包仍需能返回；必须确认反向 NEW 流量被拒绝，路由本身不等于访问权限。",
        ],
        "steps": steps,
        "commands": commands,
    }


def build_peer_site_manual_markdown(
    *,
    peer_name: str,
    peer_id: str,
    bound_username: str,
    lan_cidrs: list[str],
    global_subnet: str,
    masquerade_on_peer: bool,
) -> str:
    """根据对端元数据与中心 global_subnet 生成可下载的 Markdown 文本。

    Args:
        peer_name: 对端展示名
        peer_id: 对端 UUID（iptables 注释 peer= 同源）
        bound_username: 绑定的 VPN 用户名（CCD CN）
        lan_cidrs: 对端后方内网 CIDR 列表
        global_subnet: 中心 VPN 全局地址池 CIDR（与配置一致）
        masquerade_on_peer: 是否在说明中强调对端 SNAT 选项

    Returns:
        UTF-8 Markdown 正文
    """
    ctx = build_peer_site_manual_context(
        peer_name=peer_name,
        peer_id=peer_id,
        bound_username=bound_username,
        lan_cidrs=lan_cidrs,
        global_subnet=global_subnet,
        masquerade_on_peer=masquerade_on_peer,
    )
    overview = ctx["overview"]
    cidrs_lines = "\n".join(f"- `{c}`" for c in overview["lan_cidrs"]) or "- （未配置）"
    highlights = "\n".join(f"- {item}" for item in ctx["highlights"])
    rendered_steps: list[str] = []
    for idx, step in enumerate(ctx["steps"], start=1):
        command_block = f"```bash\n{step['command']}\n```"
        if step.get("optional"):
            command_block = (
                "<details>\n<summary>展开可选命令</summary>\n\n"
                f"{command_block}\n\n</details>"
            )
        rendered_steps.append(
            f"### {idx}. {step['title']}\n\n{step['summary']}\n\n{command_block}"
        )
    steps = "\n\n".join(rendered_steps)
    return _render_manual_template(
        "site-manual.md.in",
        {
            "PEER_NAME": overview["peer_name"],
            "PEER_ID": peer_id,
            "BOUND_USERNAME": bound_username,
            "GLOBAL_SUBNET": overview["global_subnet"],
            "CLIENT_CONFIG_PATH": overview["client_config_path"],
            "CLIENT_LOG_PATH": overview["client_log_path"],
            "CLIENT_STATUS_PATH": overview["client_status_path"],
            "HIGHLIGHTS": highlights,
            "CIDRS_LINES": cidrs_lines,
            "STEPS": steps,
        },
    ) + "\n"
