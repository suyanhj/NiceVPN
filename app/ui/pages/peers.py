# -*- coding: utf-8 -*-
"""对端站点实例（组网）管理页面：绑定用户、内网 CIDR、CCD iroute、中心 VPN_PEER"""

import html
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from nicegui import context, ui, run
from app.ui.components.feedback import safe_notify
from nicegui.functions.notify import ARG_MAP as _NICEGUI_NOTIFY_ARG_MAP

from app.core.config import load_config
from app.core.constants import LOGS_DIR, OPENVPN_MIN_VERSION, OVPN_PROFILES_DIR
from app.services.peer_instance.peer_ssh_connect import peer_row_has_usable_ssh_auth
from app.services.group.crud import GroupService
from app.services.firewall.tag_service import TagService
from app.services.peer_instance.remote_peer_ovpn import default_remote_ovpn_path
from app.services.peer_instance.service import PeerService
from app.services.user.crud import UserService
from app.ui.adapters.peers import adapt_peer_view
from app.ui.components import confirm_dialog
from app.ui.components.actions import create_action, primary_action, secondary_action
from app.ui.components.form_dialog import create_form_dialog
from app.ui.components.help import help_hint
from app.ui.components.states import empty_state, error_state
from app.ui.components.record_list import record_list_frame, record_list_viewport
from app.ui.components.server_pager import page_after_size_change, render_server_pager
from app.ui.components.status import status_badge, structured_value
from app.ui.components.toolbars import render_page_toolbar
from app.ui.copy_clipboard import copy_text_to_clipboard
from app.ui.log_reader import read_log_tail_lines

logger = logging.getLogger(__name__)
peer_remote_log = logging.getLogger("peer.remote")
_PEER_REMOTE_LOG_MAX_LINES = 180
_PEER_REMOTE_LOG_POLL_SEC = 1.0


def _parse_lan_cidrs_text(raw: str) -> list[str]:
    """将多行或逗号分隔的 CIDR 文本拆成列表（去空、去首尾空白）。"""
    if not raw or not str(raw).strip():
        return []
    parts = re.split(r"[\s,;]+", str(raw).strip())
    return [p.strip() for p in parts if p.strip()]


class PeersPage:
    """对端实例列表与 CRUD。"""

    def __init__(self) -> None:
        self.peer_service = PeerService()
        self.user_service = UserService()
        self.group_service = GroupService()
        self.list_container: ui.column | None = None
        self._peers_total_label: ui.label | None = None
        self._busy_peer_ids: set[str] = set()
        self._ng_client: Any = None
        self._mesh_sync_running = False
        self.page = 1
        self.page_size = 50
        self.total_peers = 0

    def _notify_for_page(
        self,
        message: Any,
        *,
        type: str | None = None,  # noqa: A001 与 NiceGUI / Quasar 参数一致
        position: str = "bottom",
        close_button: bool | str = False,
        color: str | None = None,
        multi_line: bool = False,
        **kwargs: Any,
    ) -> None:
        """在异步任务结束后发通知，不依赖可能已删除的弹窗 slot。"""
        client = self._ng_client
        if client is None and self.list_container is not None:
            client = getattr(self.list_container, "client", None)
        if client is None:
            logger.error("peers: 无 page client，无法弹通知: %s", message)
            return
        options = {
            _NICEGUI_NOTIFY_ARG_MAP.get(key, key): value
            for key, value in locals().items()
            if key not in ("self", "client", "message", "kwargs") and value is not None
        }
        options["message"] = str(message)
        options.update(kwargs)
        client.outbox.enqueue_message("notify", options, client.id)

    def _set_peer_row_busy(self, peer_id: str, busy: bool) -> None:
        """列表行内转圈：探测/安装期间提示该对端正在执行远端操作。"""
        pid = str(peer_id or "").strip()
        if not pid:
            return
        if busy:
            self._busy_peer_ids.add(pid)
        else:
            self._busy_peer_ids.discard(pid)
        self._refresh_list()

    def render(self) -> None:
        """使用共享后台外壳渲染对端站点主页。"""

        try:
            self._ng_client = context.client
        except RuntimeError:
            self._ng_client = None

        def primary_region() -> None:
            create_action("新建对端", icon="hub", on_click=self._show_create_dialog)

        def secondary_region() -> None:
            secondary_action(
                "刷新 Mesh 路由",
                icon="sync",
                on_click=self._sync_mesh_ccd_only,
            )
            secondary_action(
                "帮助",
                icon="help_outline",
                on_click=self._show_peers_help_dialog,
            )

        with ui.column().classes("page-shell mgmt-page peers-page--v2"):
            toolbar = render_page_toolbar(
                primary=primary_region,
                secondary=secondary_region,
            )
            toolbar.container.classes(add="peers-toolbar")

            with ui.element("section").classes(
                "mgmt-panel mgmt-panel-list peers-list-panel"
            ):
                with ui.element("div").classes("mgmt-list-head peers-list-head"):
                    with ui.row().classes("items-center gap-1"):
                        ui.label("对端列表").classes("mgmt-kicker peers-list-kicker")
                        help_hint(
                            "修改 LAN、Mesh 或用户归属后，需要让对端重新连接 OpenVPN 才会完全生效。",
                            aria_label="对端变更生效说明",
                        )
                    self._peers_total_label = ui.label("共 0 个").classes("peers-list-count")
                self.list_container = record_list_frame()

        self._refresh_list()

    def _active_usernames(self) -> list[str]:
        users = self.user_service.list_all()
        names = [str(u.get("username") or "") for u in users if u.get("status") == "active"]
        return sorted({n for n in names if n})

    def _peer_bind_select_usernames(self, *, exclude_peer_id: str | None) -> list[str]:
        """活跃用户中可被本对端选用的绑定用户名（已被其它对端绑定者除外）。"""
        bound = self.peer_service.list_bound_usernames(exclude_peer_id=exclude_peer_id)
        return [u for u in self._active_usernames() if u not in bound]

    @staticmethod
    def _filter_peer_bind_usernames(
        usernames: list[str],
        keyword: str,
        *,
        selected: str | None = None,
        virtual_ips: dict[str, str] | None = None,
    ) -> list[str]:
        """支持用户名、VPN IP 筛选；空关键字展示全部，保留当前选择。"""
        query = str(keyword or "").strip().casefold()
        ips = virtual_ips or {}
        matches = [
            name for name in usernames
            if not query or query in str(name).casefold() or query in ips.get(name, "")
        ]
        selected_name = str(selected or "").strip()
        if selected_name and selected_name in usernames and selected_name not in matches:
            matches.insert(0, selected_name)
        return matches

    def _render_peer_user_selector(
        self,
        fields: dict[str, Any],
        usernames: list[str],
        *,
        label: str,
        current_user: str | None = None,
    ) -> None:
        """可直接选择，也可按用户名或固定 VPN IP 搜索；保留当前绑定。"""
        selected = str(current_user or "").strip()
        virtual_ips = self.user_service.list_ccd_virtual_ipv4_by_username()

        def option_labels(names: list[str]) -> dict[str, str]:
            return {
                name: f"{name} · {virtual_ips[name]}" if virtual_ips.get(name) else name
                for name in names
            }

        initial_options = option_labels(usernames)
        fields["user_search"] = ui.input(
            "搜索可用用户",
            placeholder="输入用户名或 VPN 固定 IP",
        ).props("clearable").classes("w-full")
        fields["user_search_hint"] = ui.label(
            f"共 {len(usernames)} 个可用用户；可直接选择或输入关键字筛选。"
        ).classes("section-caption")
        fields["user"] = ui.select(
            options=initial_options,
            label=label,
            value=selected or None,
        ).classes("w-full")

        def update_user_options(_event=None) -> None:
            keyword = str(fields["user_search"].value or "")
            current = str(fields["user"].value or "").strip()
            query = keyword.strip().casefold()
            matches = self._filter_peer_bind_usernames(usernames, query, virtual_ips=virtual_ips)
            options = self._filter_peer_bind_usernames(
                usernames, query, selected=current, virtual_ips=virtual_ips,
            )
            fields["user"].set_options(option_labels(options), value=current or None)
            if query:
                fields["user_search_hint"].set_text(
                    f"找到 {len(matches)} 个匹配用户；当前选择会保留。"
                )
            else:
                fields["user_search_hint"].set_text(
                    f"共 {len(usernames)} 个可用用户；可直接选择或输入关键字筛选。"
                )

        fields["user_search"].on_value_change(update_user_options)

    def _render_saved_peer_route_check(self, peer_id: str) -> None:
        """检查已保存站点的 OpenVPN 路由表快照，不把 SSH 在线误当 VPN 路由可用。"""
        status_label = ui.label(
            "检查已保存的绑定；OpenVPN 状态文件可能有约 30 秒延迟。"
        ).classes("section-caption whitespace-pre-line")

        async def check() -> None:
            try:
                report = await run.io_bound(lambda: self.peer_service.inspect_route_binding(peer_id))
            except Exception as exc:
                logger.warning("读取对端路由快照失败 peer=%s: %s", peer_id, exc)
                status_label.set_text("无法读取路由快照，请检查 OpenVPN 服务状态。")
                return

            lines = [f"已保存绑定：{report['username']}"]
            if not report["instances"]:
                lines.append("未发现 OpenVPN 实例，无法确认路由归属。")
            for instance in report["instances"]:
                name = instance["name"]
                if not instance["available"]:
                    lines.append(f"{name}：无完整路由表快照")
                    continue
                presence = "在线" if instance["online"] else "未在线"
                lines.append(f"{name}：{presence}（快照：{instance['updated_at'] or '未知时间'}）")
                for cidr, owners in instance["owners"].items():
                    if owners == [report["username"]]:
                        detail = f"归属正确：{owners[0]}"
                    elif owners:
                        detail = "归属不符：" + "、".join(owners)
                    else:
                        detail = "尚无运行时路由"
                    lines.append(f"  {cidr} — {detail}")
            status_label.set_text("\n".join(lines))

        ui.button("检查路由归属", icon="route", on_click=check).props("flat no-caps")

    @staticmethod
    def _render_mesh_route_policy(
        fields: dict[str, Any],
        group_options: dict[str, str],
        tag_options: dict[str, str],
        *,
        group_ids: list[str] | None = None,
        tag_ids: list[str] | None = None,
        disabled: bool = False,
    ) -> None:
        """Mesh 推送总开关：禁用组/标签选择，但保留其值供重新开启时恢复。"""
        fields["mesh_route_push_disabled"] = ui.switch(
            "不向其他 VPN 客户端推送本站点路由",
            value=disabled,
        ).classes("w-full")
        fields["mesh"] = ui.select(
            options=group_options,
            label="Mesh 可见组（命中任一组或标签即可）",
            multiple=True,
            value=list(group_ids or []),
            with_input=True,
        ).props("use-chips clearable").classes("w-full")
        fields["mesh_tags"] = ui.select(
            options=tag_options,
            label="Mesh 可见标签（与组为 OR 关系）",
            multiple=True,
            value=list(tag_ids or []),
            with_input=True,
        ).props("use-chips clearable").classes("w-full")
        ui.label(
            "开启：不向其他用户下发本站点 LAN 路由，组/标签选择暂时禁用；"
            "关闭：未选组/标签时按原逻辑向全部活跃用户推送，已选时为 OR 关系。"
            "不会修改本站点 iroute 和中心侧防火墙。"
        ).classes("section-caption")

        def sync_mesh_policy_controls() -> None:
            skip = bool(fields["mesh_route_push_disabled"].value)
            for name in ("mesh", "mesh_tags"):
                if skip:
                    fields[name].disable()
                else:
                    fields[name].enable()

        fields["mesh_route_push_disabled"].on_value_change(
            lambda _event: sync_mesh_policy_controls()
        )
        sync_mesh_policy_controls()

    def _group_id_to_name(self) -> dict[str, str]:
        return {str(g.get("id") or ""): str(g.get("name") or "") for g in self.group_service.list_all() if g.get("id")}

    @staticmethod
    def _tag_id_to_name() -> dict[str, str]:
        return {
            str(tag.get("id") or ""): str(tag.get("name") or "")
            for tag in TagService().list_all()
            if tag.get("id")
        }

    @staticmethod
    def _peer_manual_download_filename(row: dict) -> str:
        pid = str(row.get("id") or "")
        slug = "".join(c if c.isalnum() else "-" for c in (row.get("name") or pid)[:32]).strip("-") or "peer"
        return f"{slug}-{pid[:8]}-manual.md"

    @staticmethod
    def _read_log_last_lines(path: Path, max_lines: int) -> str:
        """对端远程操作日志共享有界尾部读取，防止超长单行导致 OOM。"""
        return read_log_tail_lines(path, max_lines)

    @staticmethod
    def _markdown_for_probe_payload(data: dict, *, eff_bin: str | None = None) -> str:
        """将 probe_openvpn 返回结构转为说明用 Markdown。"""
        if not data.get("connected"):
            return f"**SSH 未连通**：{data.get('ssh_error') or 'unknown'}"
        dist = data.get("remote_distro") or {}
        dist_txt = (dist.get("pretty_name") or dist.get("name") or dist.get("id") or "—").strip()
        if data.get("installed"):
            ok = data.get("meets_requirement")
            return (
                f"**远端系统**：{dist_txt}\n\n"
                f"**OpenVPN**：已安装\n\n"
                f"- 路径：`{data.get('path')}`\n"
                f"- 版本：`{data.get('version')}`\n"
                f"- 满足最低版本 **{OPENVPN_MIN_VERSION}+**：**{'是' if ok else '否'}**"
            )
        hint = (
            f"（已试 `{eff_bin}` 及标准路径、`command -v`）"
            if eff_bin
            else "（已搜标准路径与 `command -v`）"
        )
        return f"**远端系统**：{dist_txt}\n\n未检测到 OpenVPN 可执行文件{hint}。"

    def render_manual_page(self, peer_id: str) -> None:
        """使用统一子页面外壳渲染对端部署说明。"""

        peer_id = str(peer_id or "").strip()
        try:
            row = self.peer_service.get(peer_id) if peer_id else None
        except Exception as exc:
            logger.exception("读取对端部署说明失败 peer=%s", peer_id)
            with ui.column().classes("page-shell peer-manual-page"):
                error_state(
                    str(exc),
                    title="部署说明加载失败",
                    on_retry=lambda: ui.navigate.to(f"/peers/manual?peer={peer_id}"),
                )
            return

        if not row:
            with ui.column().classes("page-shell peer-manual-page"):
                empty_state(
                    "对端部署说明不可用",
                    description="未找到该对端，请返回列表重新选择。",
                    action_label="返回对端站点",
                    on_action=lambda: ui.navigate.to("/peers"),
                    icon="description",
                )
            return

        try:
            markdown_text = self.peer_service.export_peer_manual_markdown(peer_id)
            data = self.peer_service.export_peer_manual_context(peer_id)
        except Exception as exc:
            logger.exception("生成对端部署说明失败 peer=%s", peer_id)
            with ui.column().classes("page-shell peer-manual-page"):
                error_state(
                    str(exc),
                    title="部署说明生成失败",
                    on_retry=lambda: ui.navigate.to(f"/peers/manual?peer={peer_id}"),
                )
            return

        overview = data["overview"]
        filename = self._peer_manual_download_filename(row)
        all_commands = "\n\n".join(
            str(command)
            for command in data.get("commands") or []
            if str(command).strip()
        )

        def header_actions() -> None:
            secondary_action(
                "返回",
                icon="arrow_back",
                on_click=lambda: ui.navigate.to("/peers"),
            )
            secondary_action(
                "复制基础部署命令",
                icon="content_copy",
                on_click=lambda: self._copy_manual_text(
                    all_commands,
                    "已复制全部命令",
                ),
                disabled=not bool(all_commands),
            )
            secondary_action(
                "下载配置",
                icon="vpn_key",
                on_click=lambda current=row: self._download_bound_user_ovpn(current),
            )
            primary_action(
                "下载 Markdown",
                icon="download",
                on_click=lambda: ui.download(markdown_text.encode("utf-8"), filename),
            )

        with ui.column().classes("page-shell peer-manual-page"):
            toolbar = render_page_toolbar(secondary=header_actions)
            toolbar.container.classes(add="vpn-toolbar--end")

            with ui.element("section").classes("peer-manual-grid"):
                with ui.element("div").classes("peer-manual-summary-card"):
                    ui.label("关键提醒").classes("peer-manual-section-title")
                    for item in data.get("highlights") or []:
                        with ui.element("div").classes("peer-manual-note"):
                            ui.icon("info", size="16px")
                            ui.label(str(item)).classes("peer-manual-note-text")

                with ui.element("div").classes("peer-manual-summary-card"):
                    ui.label("对端信息").classes("peer-manual-section-title")
                    self._render_manual_meta(
                        "站点名称",
                        str(row.get("name") or peer_id),
                    )
                    self._render_manual_meta("对端 ID", overview["peer_id"])
                    self._render_manual_meta("绑定用户", overview["bound_username"])
                    self._render_manual_meta("VPN 地址池", overview["global_subnet"])
                    self._render_manual_meta("客户端配置", overview["client_config_path"])
                    self._render_manual_meta("客户端日志", overview["client_log_path"])
                    cidrs = overview.get("lan_cidrs") or []
                    self._render_manual_meta(
                        "后方内网",
                        "、".join(cidrs) if cidrs else "未配置",
                    )

            with ui.element("section").classes("peer-manual-steps"):
                ui.label("执行步骤").classes("peer-manual-section-title")
                for index, step in enumerate(data.get("steps") or [], start=1):
                    self._render_manual_step(index, step)

    def _download_bound_user_ovpn(self, row: dict) -> None:
        """下载对端绑定用户的中心 .ovpn 成品。"""

        username = str(row.get("bound_username") or "").strip()
        if not username:
            safe_notify("该对端未绑定用户，无法下载客户端配置", type="warning")
            return
        path = OVPN_PROFILES_DIR / f"{username}.ovpn"
        if not path.is_file():
            safe_notify(
                f"未找到 {username} 的客户端配置，请先在用户管理生成或重新签发配置",
                type="negative",
            )
            return
        try:
            ui.download(path.read_bytes(), f"{username}.ovpn")
        except OSError as exc:
            logger.exception("读取对端绑定用户配置失败 user=%s", username)
            safe_notify(f"读取客户端配置失败: {exc}", type="negative")

    def _render_manual_meta(self, label: str, value: str) -> None:
        """渲染部署说明元信息行。"""
        with ui.element("div").classes("peer-manual-meta-row"):
            ui.label(label).classes("peer-manual-meta-label")
            ui.label(str(value or "—")).classes("peer-manual-meta-value")

    def _render_manual_step(self, idx: int, step: dict) -> None:
        """渲染部署步骤；可选步骤默认折叠，点击标题后再显示命令。"""
        command = str(step.get("command") or "").strip()
        title = str(step.get("title") or f"步骤 {idx}")
        summary = str(step.get("summary") or "")
        optional = bool(step.get("optional"))
        # 原生 details/summary 提供折叠及键盘交互，避免 Quasar expansion 独立的
        # 标题与内容槽内边距导致编号、正文和命令区错位。
        with ui.element("details" if optional else "article").classes("peer-manual-step-card"):
            with ui.element("summary" if optional else "div").classes("peer-manual-step-head"):
                with ui.element("span").classes("peer-manual-step-index"):
                    ui.label(str(idx))
                with ui.element("div").classes("peer-manual-step-copy"):
                    ui.label(title).classes("peer-manual-step-title")
                    ui.label(summary).classes("peer-manual-step-summary")
                if optional:
                    ui.icon("expand_more", size="22px").classes(
                        "peer-manual-step-chevron"
                    ).props('aria-hidden="true"')
            if command:
                self._render_manual_command(command)

    def _render_manual_command(self, command: str) -> None:
        """渲染可复制的 bash 命令块。"""
        with ui.element("div").classes("peer-manual-command"):
            with ui.element("div").classes("peer-manual-command-head"):
                ui.label("bash").classes("peer-manual-command-lang")
                ui.button(
                    "复制",
                    icon="content_copy",
                    on_click=lambda t=command: self._copy_manual_text(t, "已复制命令"),
                ).props("flat dense no-caps no-ripple").classes("peer-manual-copy-btn")
            ui.html(f"<pre><code>{html.escape(command)}</code></pre>").classes("peer-manual-command-code")

    @staticmethod
    async def _copy_manual_text(text: str, message: str) -> None:
        """复制部署说明文本并给出提示。"""
        if not str(text or "").strip():
            safe_notify("没有可复制的内容", type="warning")
            return
        if await copy_text_to_clipboard(text):
            safe_notify(message, type="positive")

    def _show_peer_config_push_dialog(self, row: dict) -> None:
        """集中推送对端客户端配置、systemd service 与 iptables 规则。"""
        pid = str(row.get("id") or "")
        if not pid:
            safe_notify("缺少对端 ID", type="negative")
            return
        if not str(row.get("ssh_host") or "").strip() or not str(row.get("ssh_username") or "").strip():
            safe_notify("请先填写 SSH 主机与用户名", type="warning")
            return
        if not peer_row_has_usable_ssh_auth(row):
            safe_notify("请配置 SSH 密码或私钥，或使用系统设置中的全局私钥", type="warning")
            return
        uname = str(row.get("bound_username") or "").strip()
        try:
            default_r = default_remote_ovpn_path(uname)
        except ValueError:
            default_r = "/etc/openvpn/client/client.conf"

        custom_tmp: dict[str, str | None] = {"path": None}
        with ui.dialog() as dialog, ui.card().classes(
            "w-full max-w-xl peers-operation-dialog"
        ):
            ui.label("对端配置推送").classes("text-h6 peers-operation-dialog__title")
            ui.label(
                "按需经 SSH 推送客户端配置、systemd 或站点防火墙；各项操作相互独立，远端需 root 或免密 sudo。"
            ).classes("text-caption text-grey q-mb-sm")
            reuse_existing = ui.switch("对端已安装 OpenVPN（复用现有环境）", value=False)
            reuse_hint = ui.label(
                "开启后跳过客户端配置和 systemd 操作，不检查远端配置文件或 service；仅执行下方勾选的站点防火墙推送。"
            ).classes("text-caption text-grey")
            reuse_hint.set_visibility(False)
            push_ovpn = ui.checkbox("推送客户端配置", value=True)
            push_service = ui.checkbox("推送并启用 systemd", value=True)
            push_fw = ui.checkbox("推送对端站点防火墙（iptables）", value=True)
            ui.separator().classes("q-my-sm")
            fw_box = ui.column().classes("w-full q-gutter-xs")
            with fw_box:
                ui.label("iptables 推送参数").classes("text-caption text-grey")
                snat_sw = ui.switch("对端 POSTROUTING SNAT", value=bool(row.get("masquerade_on_peer")))
            fw_box.set_visibility(bool(push_fw.value))
            push_fw.on_value_change(lambda _: fw_box.set_visibility(bool(push_fw.value)))
            ui.separator().classes("q-my-sm")
            ovpn_box = ui.column().classes("w-full q-gutter-xs")
            with ovpn_box:
                src_sel = ui.select(
                    {
                        "center": "使用中心生成的配置",
                        "custom": "使用本机已修改的 .ovpn",
                    },
                    value="center",
                    label="客户端配置来源",
                ).classes("w-full")
                path_in = ui.input("客户端配置远端路径", value=default_r).classes("w-full")
                custom_box = ui.column().classes("w-full")
                with custom_box:
                    async def _on_custom_ovpn_upload(e) -> None:
                        try:
                            raw = await e.file.read()
                            suf = Path(getattr(e.file, "name", "") or "profile").suffix or ".ovpn"
                            fd, tmp = tempfile.mkstemp(suffix=suf)
                            try:
                                os.write(fd, raw)
                            finally:
                                os.close(fd)
                            old = custom_tmp.get("path")
                            if old:
                                Path(old).unlink(missing_ok=True)
                            custom_tmp["path"] = tmp
                            safe_notify(f"已选择本机文件: {getattr(e.file, 'name', '')}", type="positive")
                        except Exception as exc:
                            peer_remote_log.exception("读取本机上传 .ovpn 失败")
                            safe_notify(str(exc), type="negative")
                            raise RuntimeError(f"读取本机上传失败: {exc}") from exc

                    ui.upload(
                        label="选择 .ovpn 文件",
                        on_upload=_on_custom_ovpn_upload,
                        auto_upload=True,
                        max_files=1,
                    ).props('accept=".ovpn,application/x-openvpn,text/plain,*"').classes("w-full")
                custom_box.set_visibility(False)
                src_sel.on_value_change(lambda _: custom_box.set_visibility(src_sel.value == "custom"))
            def _sync_existing_mode_visibility() -> None:
                reuse = bool(reuse_existing.value)
                reuse_hint.set_visibility(reuse)
                push_ovpn.set_visibility(not reuse)
                push_service.set_visibility(not reuse)
                ovpn_box.set_visibility(bool(push_ovpn.value) and not reuse)

            ovpn_box.set_visibility(bool(push_ovpn.value))
            push_ovpn.on_value_change(lambda _: _sync_existing_mode_visibility())
            reuse_existing.on_value_change(lambda _: _sync_existing_mode_visibility())

            result_box = ui.column().classes("w-full min-h-[80px] q-mt-sm")

            async def do_push() -> None:
                if reuse_existing.value:
                    selected = bool(push_fw.value)
                else:
                    selected = any(
                        (push_ovpn.value, push_service.value, push_fw.value)
                    )
                if not selected:
                    safe_notify("请至少勾选一个推送项", type="warning")
                    return
                result_box.clear()
                with result_box:
                    ui.label("推送中…").classes("text-grey")
                lines: list[str] = []
                service_config_path = (path_in.value or "").strip() or None
                try:
                    if reuse_existing.value:
                        # 复用模式不接管远端 OpenVPN：不探测版本、不检查客户端配置或
                        # systemd 状态，也不因这些本地环境差异阻断独立的站点防火墙推送。
                        lines.append(
                            "- 复用现有 OpenVPN 环境：跳过客户端配置与 systemd，不检查或修改其现状"
                        )

                    else:
                        if push_ovpn.value:
                            mode = str(src_sel.value or "center")
                            if mode == "custom":
                                local_pre = custom_tmp.get("path")
                                if not local_pre or not Path(local_pre).is_file():
                                    raise ValueError("请先上传本机 .ovpn 文件")
                                ovpn_data = await run.io_bound(
                                    lambda lp=local_pre: self.peer_service.deploy_peer_ovpn_from_local_path_via_ssh(
                                        pid, lp, remote_path=service_config_path
                                    )
                                )
                            else:
                                ovpn_data = await run.io_bound(
                                    lambda: self.peer_service.deploy_peer_ovpn_via_ssh(pid, remote_path=service_config_path)
                                )
                            service_config_path = str(ovpn_data.get("remote_path") or service_config_path or "").strip() or None
                            lines.append(f"- 客户端配置：已推送到 {ovpn_data.get('remote_path')}")
                        if push_service.value:
                            service_data = await run.io_bound(
                                lambda: self.peer_service.deploy_peer_client_systemd_via_ssh(
                                    pid,
                                    config_path=service_config_path,
                                )
                            )
                            lines.append(f"- service：已启用 {service_data.get('service')}")

                    if push_fw.value:
                        snat_enabled = bool(snat_sw.value)
                        fw_data = await run.io_bound(
                            lambda: self.peer_service.deploy_peer_site_firewall_via_ssh(
                                pid,
                                masquerade_on_peer=snat_enabled,
                            )
                        )
                        fw_status = "已是最新，跳过重写" if fw_data.get("already_current") else "已下发"
                        lines.append(
                            f"- 对端站点防火墙：{fw_status}，SNAT 转换规则 {fw_data.get('masquerade_rules', 0)} 条"
                        )
                except Exception as exc:
                    peer_remote_log.error("对端配置推送失败 peer=%s: %s", pid, exc)
                    result_box.clear()
                    with result_box:
                        if lines:
                            ui.markdown("\n".join(lines))
                        ui.label(f"操作中止：{exc}").classes("text-negative")
                    return
                finally:
                    if custom_tmp.get("path"):
                        try:
                            Path(custom_tmp["path"]).unlink(missing_ok=True)
                        except OSError:
                            pass
                        custom_tmp["path"] = None
                result_box.clear()
                with result_box:
                    ui.markdown("**推送完成**\n\n" + "\n".join(lines))
                safe_notify(
                    "对端站点防火墙推送完成"
                    if reuse_existing.value
                    else "对端配置推送完成",
                    type="positive",
                )

            with ui.row().classes("w-full justify-end q-gutter-sm q-mt-md"):
                secondary_action("关闭", on_click=dialog.close)
                primary_action("开始推送", icon="cloud_upload", on_click=do_push)
        dialog.open()

    def _show_peer_openvpn_setup_dialog(self, row: dict) -> None:
        """SSH 自动探测并安装/装配 OpenVPN 客户端。"""
        pid = str(row.get("id") or "")
        if not pid:
            safe_notify("缺少对端 ID", type="negative")
            return
        if not str(row.get("ssh_host") or "").strip() or not str(row.get("ssh_username") or "").strip():
            safe_notify("请先填写 SSH 主机与用户名", type="warning")
            return
        if not peer_row_has_usable_ssh_auth(row):
            safe_notify("请配置 SSH 密码或私钥，或使用系统设置中的全局私钥", type="warning")
            return
        eff_bin = str(row.get("ssh_openvpn_binary") or "").strip() or None
        with ui.dialog() as dialog, ui.card().classes(
            "w-full max-w-lg peers-operation-dialog"
        ):
            dialog_state = {"open": True}
            dialog.on("hide", lambda _: dialog_state.update(open=False))
            ui.label("OpenVPN 客户端一键装配").classes(
                "text-h6 peers-operation-dialog__title"
            )
            ui.label(
                "已安装只跳过软件安装；仍会同步 OVPN、systemd、iptables 并做最终状态校验。详单见 data/logs/peer-remote.log。"
            ).classes("text-caption text-grey q-mb-sm")
            result_box = ui.column().classes("w-full min-h-[60px] q-mt-sm")

            async def do_run() -> None:
                if not dialog_state["open"]:
                    return
                result_box.clear()
                with result_box:
                    ui.label("探测中…（安装可能需数分钟）").classes("text-grey")
                self._set_peer_row_busy(pid, True)
                try:
                    data = await run.io_bound(lambda: self.peer_service.ensure_openvpn_on_peer_via_ssh(pid))
                except ValueError as exc:
                    peer_remote_log.error("对端 OpenVPN 探测/安装参数错误: %s", exc)
                    if dialog_state["open"]:
                        result_box.clear()
                        with result_box:
                            ui.label(str(exc)).classes("text-negative")
                    self._notify_for_page(str(exc), type="negative")
                    return
                except RuntimeError as exc:
                    peer_remote_log.error("对端 OpenVPN 探测/安装失败: %s", exc)
                    if dialog_state["open"]:
                        result_box.clear()
                        with result_box:
                            ui.label(str(exc)).classes("text-negative")
                    self._notify_for_page(str(exc), type="negative")
                    return
                except Exception as exc:
                    peer_remote_log.exception("对端 OpenVPN 探测/安装异常")
                    if dialog_state["open"]:
                        result_box.clear()
                        with result_box:
                            ui.label(str(exc)).classes("text-negative")
                    self._notify_for_page(str(exc), type="negative")
                    return
                finally:
                    self._set_peer_row_busy(pid, False)

                if not dialog_state["open"]:
                    self._notify_for_page("对端一键装配已完成", type="positive")
                    return
                result_box.clear()
                probe = data.get("probe") or {}
                inst = data.get("install") or {}
                push = data.get("ovpn_push")
                push_md = ""
                install_md = (
                    "**软件安装**：已存在且版本满足，跳过安装"
                    if data.get("skipped_install")
                    else "**软件安装**：已完成"
                )
                if isinstance(push, dict):
                    if push.get("ok"):
                        push_md = f"\n\n**已自动推送 .ovpn** → `{push.get('remote_path')}`（{push.get('bytes')} 字节）"
                    elif push.get("error"):
                        push_md = f"\n\n**自动推 .ovpn 失败**：{push.get('error')}（可用 **配置推送**）"
                sd = data.get("systemd_client") or {}
                fw = data.get("peer_firewall") or {}
                verification = data.get("verification") or {}
                post_md = ""
                if isinstance(sd, dict) and sd.get("ok"):
                    source_label = "官方模板" if sd.get("unit_source") == "official" else "兜底 unit"
                    post_md += (
                        f"\n\n**systemd**：已启用 **{sd.get('service')}**（{source_label}，"
                        f"`{sd.get('config_path')}`）"
                    )
                elif isinstance(sd, dict) and sd.get("error"):
                    post_md += f"\n\n**systemd**：失败 — {sd.get('error')}"
                if isinstance(fw, dict) and fw.get("ok"):
                    post_md += "\n\n**对端 iptables**：已下发（global_subnet → VPN_PEER）"
                elif isinstance(fw, dict) and fw.get("error"):
                    post_md += f"\n\n**对端 iptables**：失败 — {fw.get('error')}"
                if isinstance(verification, dict):
                    service_name = verification.get("service") or "openvpn-client"
                    active = verification.get("is_active") or verification.get("active_state") or "—"
                    post_md += (
                        f"\n\n**最终校验**：`{service_name}` = **{active}**，"
                        f"配置文件={'存在' if verification.get('config_exists') else '缺失'}"
                    )
                with result_box:
                    ui.markdown(
                        "**一键装配完成**\n\n"
                        f"{install_md}"
                        f"{push_md}{post_md}\n\n"
                        f"- 路径：`{probe.get('path') or '—'}`\n"
                        f"- 版本：`{probe.get('version') or '—'}`\n"
                        f"- 发行版：`{inst.get('pretty_name') or inst.get('distro_id') or probe.get('remote_distro', {}).get('pretty_name') or '—'}`\n"
                        "完整日志：**data/logs/peer-remote.log**。"
                    )
                self._notify_for_page("对端安装流程已结束", type="positive")

            def close_dialog() -> None:
                dialog_state["open"] = False
                dialog.close()

            with ui.row().classes("w-full justify-end q-gutter-sm q-mt-md"):
                secondary_action("关闭", on_click=close_dialog)
                primary_action("开始装配", icon="build", on_click=do_run)
        dialog.open()

    def _show_peer_remote_log_dialog(self, row: dict) -> None:
        """独立右侧侧栏查看对端 SSH / 安装日志。"""
        name = str(row.get("name") or row.get("id") or "对端")
        log_path = LOGS_DIR / "peer-remote.log"
        state = {"open": True}
        log_label_ref: dict[str, object | None] = {"label": None}
        timer_ref: dict[str, object | None] = {"timer": None}

        with ui.dialog().props("position=right maximized") as dialog, ui.card().classes(
            "peer-remote-log-drawer w-[min(100vw,42rem)] h-full no-wrap"
        ):
            def close_log_dialog() -> None:
                state["open"] = False
                timer = timer_ref.get("timer")
                if timer is not None:
                    timer.deactivate()  # type: ignore[attr-defined]
                dialog.close()

            def on_hide(_: object) -> None:
                state["open"] = False
                timer = timer_ref.get("timer")
                if timer is not None:
                    timer.deactivate()  # type: ignore[attr-defined]

            dialog.on("hide", on_hide)

            with ui.element("div").classes("peer-manual-drawer-head"):
                with ui.element("div").classes("min-w-0"):
                    ui.label("对端远程日志").classes("peer-manual-title")
                    ui.label(name).classes("peer-manual-subtitle")
                ui.button(icon="close", on_click=close_log_dialog).props("flat round dense no-caps no-ripple")
            ui.label(f"日志：{log_path}").classes("peer-manual-hint")
            log_box = ui.column().classes("peer-remote-log-frame w-full flex-1")

            def set_log_body(text: str) -> None:
                if not state["open"]:
                    return
                if log_label_ref["label"] is None:
                    log_box.clear()
                    with log_box:
                        with ui.element("div").classes("peer-remote-log-viewport"):
                            log_label_ref["label"] = ui.label(text).classes(
                                "w-full whitespace-pre-wrap break-words font-mono text-left"
                            )
                else:
                    log_label_ref["label"].text = text  # type: ignore[attr-defined]

            def refresh_log() -> None:
                if not state["open"]:
                    return
                try:
                    body = self._read_log_last_lines(log_path, _PEER_REMOTE_LOG_MAX_LINES)
                except FileNotFoundError:
                    body = f"日志文件尚未生成：{log_path}"
                except OSError as exc:
                    logger.error("读取对端远程日志失败: %s", exc)
                    body = f"读取日志失败：{exc}"
                set_log_body(body)

            refresh_log()
            realtime_sw = ui.switch(
                f"实时（尾 {_PEER_REMOTE_LOG_MAX_LINES} 行 / ~{_PEER_REMOTE_LOG_POLL_SEC:g}s）",
                value=True,
            ).classes("q-mx-md")
            timer = ui.timer(
                _PEER_REMOTE_LOG_POLL_SEC,
                lambda: refresh_log() if realtime_sw.value else None,
                active=True,
            )
            timer_ref["timer"] = timer

            def on_realtime_change() -> None:
                if realtime_sw.value:
                    timer.activate()
                    refresh_log()
                else:
                    timer.deactivate()

            realtime_sw.on_value_change(lambda _: on_realtime_change())
            with ui.row().classes("peer-manual-drawer-foot"):
                secondary_action("刷新", icon="refresh", on_click=refresh_log)
                secondary_action("关闭", on_click=close_log_dialog)
        dialog.open()

    async def _apply_peer_snat_policy_after_save(self, peer_id: str, *, source: str) -> None:
        """保存对端后按 SNAT 策略幂等下发远端规则。"""
        self._set_peer_row_busy(peer_id, True)
        try:
            data = await run.io_bound(lambda: self.peer_service.deploy_peer_site_firewall_via_ssh(peer_id))
        except Exception as exc:
            logger.error("%s后下发对端 SNAT 策略失败 peer=%s: %s", source, peer_id, exc)
            peer_remote_log.error("%s后下发对端 SNAT 策略失败 peer=%s: %s", source, peer_id, exc)
            self._notify_for_page(f"SNAT 策略下发失败: {exc}", type="negative", multi_line=True)
            return
        finally:
            self._set_peer_row_busy(peer_id, False)
        status = "已存在" if isinstance(data, dict) and data.get("already_current") else "已下发"
        self._notify_for_page(f"SNAT 策略{status}", type="positive")

    def _sync_mesh_ccd_only(self) -> None:
        """手动刷新 Mesh CCD，并阻止重复点击。"""

        if self._mesh_sync_running:
            safe_notify("Mesh 路由正在刷新，请稍候", type="info")
            return
        self._mesh_sync_running = True
        try:
            self.peer_service.sync_all_mesh_push_routes_in_ccd()
        except RuntimeError as exc:
            logger.error("手动刷新 mesh CCD 失败: %s", exc)
            safe_notify(str(exc), type="negative")
            return
        finally:
            self._mesh_sync_running = False
        safe_notify("已重写各用户 CCD 中的 Mesh 路由", type="positive")

    def _show_peers_help_dialog(self) -> None:
        """右侧说明栏：精简要点 + 快捷跳转。"""
        with ui.dialog().props("position=right maximized") as dialog, ui.card().classes(
            "w-[min(100vw,28rem)] h-full no-wrap overflow-y-auto q-pa-md peers-help-panel peers-help-panel--v2"
        ):
            with ui.row().classes("w-full items-center justify-between q-mb-sm"):
                ui.label("绑定与运维说明").classes("text-h6")
                ui.button(icon="close", on_click=dialog.close).props("flat round dense no-caps")
            ui.markdown(
                f"""
- **绑定**：在 **用户管理** 建用户；**一人一对端**。下拉不含已被占用的名。
- **`.ovpn`**：`{OVPN_PROFILES_DIR}/<用户名>.ovpn`
- **行内**：**扳手**=探测/安装并装配；**云上传**=单独推配置、service、iptables。日志：**data/logs/peer-remote.log**
- **生效**：仅换绑时只刷新旧、新绑定用户会话，普通客户端无需重连；修改内网 / Mesh / 归组后，受影响的客户端需重连。
- **细则**：**配置推送** 可重试基础规则；远端策略在 **防火墙规则**。
"""
            )

            def _go_users() -> None:
                dialog.close()
                ui.navigate.to("/users")

            def _go_firewall() -> None:
                dialog.close()
                ui.navigate.to("/firewall")

            ui.label("快捷跳转").classes("peers-help-jump-label")
            with ui.column().classes("w-full gap-sm q-mt-xs"):
                ui.button("用户管理", icon="people", on_click=_go_users).props(
                    "flat no-caps no-ripple align=left icon-right=arrow_forward"
                ).classes("peers-help-jump-btn")
                ui.button("防火墙", icon="shield", on_click=_go_firewall).props(
                    "flat no-caps no-ripple align=left icon-right=arrow_forward"
                ).classes("peers-help-jump-btn")
        dialog.open()

    def _has_global_ssh_key(self) -> bool:
        """是否配置了系统级 SSH 私钥；读取失败时按不可用处理。"""

        try:
            cfg = load_config()
        except Exception:
            logger.exception("读取全局 SSH 配置失败")
            return False
        return bool(str(cfg.get("global_ssh_private_key") or "").strip())

    def _load_peer_page(self) -> tuple[list[dict], int]:
        page_method = getattr(self.peer_service, "list_page", None)
        offset = max(0, (self.page - 1) * self.page_size)
        if callable(page_method):
            peers, total = page_method(
                offset=offset,
                limit=self.page_size,
                sort_by="name",
            )
            return [dict(peer) for peer in peers], int(total)

        peers = sorted(
            self.peer_service.list_all(),
            key=lambda item: (item.get("name") or "", item.get("id") or ""),
        )
        total = len(peers)
        return peers[offset : offset + self.page_size], total

    def _refresh_list(self) -> None:
        """刷新当前 SQLite 对端页，并隔离列表读取异常。"""

        if self.list_container is None or getattr(self.list_container, "is_deleted", False):
            return
        try:
            peers, total = self._load_peer_page()
            pages = max(1, (total + self.page_size - 1) // self.page_size)
            if self.page > pages:
                self.page = pages
                peers, total = self._load_peer_page()
        except Exception as exc:
            logger.exception("加载对端列表失败")
            if self._peers_total_label is not None:
                self._peers_total_label.text = "加载失败"
            self.list_container.clear()
            with self.list_container:
                error_state(
                    str(exc),
                    title="对端列表加载失败",
                    on_retry=self._refresh_list,
                )
            return

        self.total_peers = int(total)
        if self._peers_total_label is not None:
            self._peers_total_label.text = f"共 {total} 个"
        self.list_container.clear()
        try:
            with self.list_container:
                self._render_peer_list(peers)
                if total > 0:
                    render_server_pager(
                        total=total,
                        page=self.page,
                        page_size=self.page_size,
                        on_change=self._on_peer_page_change,
                        on_page_size_change=self._on_peer_page_size_change,
                    )
        except Exception as exc:
            logger.exception("渲染对端辅助数据失败")
            if self._peers_total_label is not None:
                self._peers_total_label.text = "辅助数据失败"
            self.list_container.clear()
            with self.list_container:
                error_state(
                    str(exc),
                    title="对端辅助数据加载失败",
                    on_retry=self._refresh_list,
                )

    def _on_peer_page_change(self, page: int) -> None:
        target = max(1, int(page))
        pages = max(1, (self.total_peers + self.page_size - 1) // self.page_size)
        target = min(target, pages)
        if target == self.page:
            return
        self.page = target
        self._refresh_list()

    def _on_peer_page_size_change(self, page_size: int) -> None:
        new_size = max(1, int(page_size))
        if new_size == self.page_size:
            return
        self.page = page_after_size_change(
            page=self.page,
            old_size=self.page_size,
            new_size=new_size,
        )
        self.page_size = new_size
        self._refresh_list()

    def _render_peer_list(self, peers: list[dict]) -> None:
        if not peers:
            empty_state(
                "暂无对端站点",
                description="创建对端后，可以配置站点 LAN、Mesh 路由和远程 OpenVPN 运维。",
                action_label="新建对端",
                on_action=self._show_create_dialog,
                icon="hub",
            )
            return
        group_names = self._group_id_to_name()
        tag_names = self._tag_id_to_name()
        has_global_key = self._has_global_ssh_key()
        with record_list_viewport("peers-record-list"):
            for row in peers:
                self._render_peer_card(
                    row,
                    group_names=group_names,
                    tag_names=tag_names,
                    has_global_ssh_key=has_global_key,
                )

    def _render_peer_card(
        self,
        row: dict,
        *,
        group_names: dict[str, str] | None = None,
        tag_names: dict[str, str] | None = None,
        has_global_ssh_key: bool = False,
    ) -> None:
        """使用统一状态和操作层级渲染单个对端。"""

        peer_id = str(row.get("id") or "")
        view = adapt_peer_view(
            row,
            group_names=group_names or {},
            tag_names=tag_names or {},
            has_global_ssh_key=has_global_ssh_key,
            busy=peer_id in self._busy_peer_ids,
        )

        with ui.element("article").classes("mgmt-record-card peers-record-card"):
            with ui.element("div").classes("mgmt-record-main peers-record-main"):
                with ui.element("div").classes("peers-record-avatar"):
                    if view["busy"]:
                        ui.spinner(size="28px", color="primary", thickness=2)
                    else:
                        ui.icon("settings_input_component", size="22px")

                with ui.element("div").classes("mgmt-record-copy peers-record-copy"):
                    with ui.row().classes("items-center gap-2 flex-wrap"):
                        ui.label(str(view["name"])).classes("peers-record-name")
                        status_badge(
                            str(view["connection_tone"]),
                            label=str(view["connection_label"]),
                            icon="cloud_done" if view["ssh_verified"] else "cloud_off",
                            tooltip=str(view["connection_tooltip"] or ""),
                        )
                        if view["remote_operation_label"]:
                            status_badge(
                                str(view["remote_operation_tone"]),
                                label=str(view["remote_operation_label"]),
                                icon="error" if view["remote_operation_tone"] == "failed" else "check_circle",
                                tooltip=str(view["remote_operation_tooltip"] or ""),
                            )
                    with ui.element("div").classes("peers-record-meta"):
                        with ui.element("span").classes("peers-record-meta-tag"):
                            ui.icon("person", size="14px")
                            ui.label(str(view["bound_username"]))
                        with ui.element("span").classes("peers-record-meta-tag"):
                            ui.icon("lan", size="14px")
                            ui.label(str(view["lan_label"]))
                        with ui.element("span").classes("peers-record-meta-tag"):
                            ui.icon("route", size="14px")
                            ui.label(f"Mesh: {view['mesh_label']}")
                    with ui.row().classes("items-center gap-2 flex-wrap q-mt-xs"):
                        structured_value(
                            peer_id or "—",
                            kind="serial",
                            copyable=bool(peer_id),
                            copy_message="对端 ID 已复制",
                            tooltip="完整对端 ID",
                        )
                        if view["ssh_host"]:
                            ui.label(
                                f"SSH {view['ssh_username']}@{view['ssh_host']}:{view['ssh_port']}"
                            ).classes("section-caption")

            with ui.element("div").classes("mgmt-actions peers-record-actions"):
                install_tip = (
                    str(view["connection_reason"])
                    if not view["can_install"] and not view["busy"]
                    else ("远程操作进行中" if view["busy"] else "一键装配")
                )
                install_button = ui.button(
                    icon="build",
                    on_click=lambda current=row: self._show_peer_openvpn_setup_dialog(current),
                ).props("flat round dense aria-label='一键装配'").classes(
                    "peers-icon-action peers-icon-action--primary"
                )
                install_button.tooltip(install_tip)
                if not bool(view["can_install"]):
                    install_button.disable()

                push_tip = (
                    str(view["connection_reason"])
                    if not view["can_push"] and not view["busy"]
                    else ("远程操作进行中" if view["busy"] else "推送配置")
                )
                push_button = ui.button(
                    icon="cloud_upload",
                    on_click=lambda current=row: self._show_peer_config_push_dialog(current),
                ).props("flat round dense aria-label='推送配置'").classes(
                    "peers-icon-action"
                )
                push_button.tooltip(push_tip)
                if not bool(view["can_push"]):
                    push_button.disable()

                ui.button(
                    icon="dns",
                    on_click=lambda pid=peer_id: ui.navigate.to(
                        f"/services?tab=peers&peer={pid}"
                    ),
                ).props("flat round dense aria-label='服务管理'").classes(
                    "peers-icon-action"
                ).tooltip("服务管理")

                ui.button(
                    icon="article",
                    on_click=lambda current=row: self._show_peer_remote_log_dialog(current),
                ).props("flat round dense aria-label='远程日志'").classes(
                    "peers-icon-action"
                ).tooltip("远程日志")

                ui.button(
                    icon="description",
                    on_click=lambda pid=peer_id: ui.navigate.to(
                        f"/peers/manual?peer={pid}"
                    ),
                ).props("flat round dense aria-label='部署说明'").classes(
                    "peers-icon-action"
                ).tooltip("部署说明")

                edit_button = ui.button(
                    icon="edit",
                    on_click=lambda current=row: self._show_edit_dialog(current),
                ).props("flat round dense aria-label='编辑'").classes(
                    "peers-icon-action"
                ).tooltip("编辑")
                if not bool(view["can_edit"]):
                    edit_button.disable()

                delete_button = ui.button(
                    icon="delete",
                    on_click=lambda current=row: self._confirm_delete(current),
                ).props("flat round dense aria-label='删除'").classes(
                    "peers-icon-action peers-icon-action--danger"
                ).tooltip("删除")
                if not bool(view["can_delete"]):
                    delete_button.disable()

    def _show_create_dialog(self) -> None:
        """使用统一表单创建对端，并按认证模式联动 SSH 凭据字段。"""

        usernames = self._peer_bind_select_usernames(exclude_peer_id=None)
        if not usernames:
            safe_notify(
                "无可用绑定用户（均已占用或无活跃用户）。请先建用户或释放占用。",
                type="warning",
            )
            logger.warning("新建对端：绑定用户下拉为空")
            return

        group_options = self._group_id_to_name()
        tag_options = self._tag_id_to_name()
        fields: dict[str, Any] = {}

        def body() -> None:
            ui.label("基础信息").classes("section-caption")
            fields["name"] = ui.input("显示名称").classes("w-full")
            self._render_peer_user_selector(
                fields,
                usernames,
                label="绑定用户（每用户一个对端，须有 CCD）",
            )
            fields["cidrs"] = ui.textarea(
                label="后方内网 CIDR（多行或逗号分隔）",
                placeholder="例如 192.168.10.0/24",
            ).classes("w-full")

            ui.label("路由策略").classes("section-caption q-mt-sm")
            self._render_mesh_route_policy(fields, group_options, tag_options)
            fields["masq"] = ui.checkbox("启用对端 SNAT 策略", value=False)

            ui.label("SSH 连接").classes("section-caption q-mt-sm")
            fields["ssh_host"] = ui.input("SSH 主机（可选）").classes("w-full")
            fields["ssh_user"] = ui.input("SSH 用户名（可选，检测时用）").classes("w-full")
            fields["ssh_port"] = ui.number(
                "SSH 端口",
                value=22,
                min=1,
                max=65535,
                step=1,
            ).classes("w-full")
            fields["ssh_auth"] = ui.select(
                options={
                    "none": "不保存对端凭据（可使用系统全局私钥）",
                    "password": "SSH 密码",
                    "key": "SSH 私钥",
                },
                label="SSH 认证",
                value="none",
            ).classes("w-full")

            password_box = ui.column().classes("w-full")
            with password_box:
                fields["ssh_password"] = ui.input(
                    "SSH 密码",
                    password=True,
                    password_toggle_button=True,
                ).classes("w-full")

            key_box = ui.column().classes("w-full gap-2")
            with key_box:
                fields["ssh_key"] = ui.textarea(
                    label="SSH 私钥 PEM（留空时可使用系统全局私钥）",
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY----- …",
                ).classes("w-full").props('rows="5"')

                async def handle_key_upload(event) -> None:
                    try:
                        raw = await event.file.read()
                        fields["ssh_key"].set_value(raw.decode("utf-8", errors="replace"))
                        safe_notify(f"已载入私钥文件: {event.file.name}", type="positive")
                    except Exception as exc:
                        filename = getattr(event.file, "name", "")
                        logger.exception("新建对端：读取上传私钥失败 file=%s", filename)
                        safe_notify(f"读取上传失败 ({filename}): {exc}", type="negative")
                        raise RuntimeError(f"读取上传私钥失败: {exc}") from exc

                ui.upload(
                    label="或上传私钥文件",
                    on_upload=handle_key_upload,
                    auto_upload=True,
                    max_files=1,
                ).props('accept=".pem,.key,text/plain,*"').classes("w-full")
                fields["ssh_key_passphrase"] = ui.input(
                    "私钥口令（若密钥文件有加密）",
                    password=True,
                    password_toggle_button=True,
                ).classes("w-full")

            def sync_auth_fields() -> None:
                mode = str(fields["ssh_auth"].value or "none")
                password_box.set_visibility(mode == "password")
                key_box.set_visibility(mode == "key")

            fields["ssh_auth"].on_value_change(lambda _event: sync_auth_fields())
            sync_auth_fields()

            ui.label("远端运行参数").classes("section-caption q-mt-sm")
            fields["ssh_openvpn_binary"] = ui.input(
                "远端 openvpn 路径（可选）",
                placeholder="例 /opt/openvpn/current/sbin/openvpn；留空则 PATH 探测",
            ).classes("w-full")
            fields["auto_install"] = ui.checkbox("创建后自动装配", value=False)

        async def submit() -> bool:
            name = str(fields["name"].value or "").strip()
            if not name:
                safe_notify("请填写显示名称", type="warning")
                return False
            username = str(fields["user"].value or "").strip()
            if not username:
                safe_notify("请选择绑定用户", type="warning")
                return False

            auth_mode = str(fields["ssh_auth"].value or "none")
            payload = {
                "name": name,
                "bound_username": username,
                "lan_cidrs": _parse_lan_cidrs_text(fields["cidrs"].value or ""),
                "mesh_route_push_disabled": bool(fields["mesh_route_push_disabled"].value),
                "mesh_route_visible_group_ids": [
                    str(value).strip()
                    for value in (fields["mesh"].value or [])
                    if str(value).strip()
                ],
                "mesh_route_visible_tag_ids": [
                    str(value).strip()
                    for value in (fields["mesh_tags"].value or [])
                    if str(value).strip()
                ],
                "ssh_host": str(fields["ssh_host"].value or "").strip(),
                "ssh_username": str(fields["ssh_user"].value or "").strip(),
                "ssh_port": int(fields["ssh_port"].value or 22),
                "ssh_auth": auth_mode,
                "ssh_password": (
                    str(fields["ssh_password"].value or "").strip()
                    if auth_mode == "password"
                    else ""
                ),
                "ssh_private_key": (
                    str(fields["ssh_key"].value or "").strip()
                    if auth_mode == "key"
                    else ""
                ),
                "ssh_private_key_passphrase": (
                    str(fields["ssh_key_passphrase"].value or "").strip()
                    if auth_mode == "key"
                    else ""
                ),
                "ssh_openvpn_binary": str(fields["ssh_openvpn_binary"].value or "").strip(),
                "masquerade_on_peer": bool(fields["masq"].value),
                "auto_install_on_peer": bool(fields["auto_install"].value),
            }

            if payload["ssh_host"] and not payload["ssh_username"]:
                safe_notify("填写 SSH 主机后必须同时填写 SSH 用户名", type="warning")
                return False

            try:
                created = self.peer_service.create(payload)
            except (ValueError, RuntimeError) as exc:
                logger.error("创建对端失败: %s", exc)
                safe_notify(str(exc), type="negative")
                return False

            peer_id = str(created.get("id") or "")
            form.close()
            self._notify_for_page("已创建；请通知客户端重连以更新路由。", type="positive")
            self._refresh_list()

            if bool(fields["auto_install"].value) and peer_id:
                self._set_peer_row_busy(peer_id, True)
                try:
                    data = await run.io_bound(
                        lambda: self.peer_service.ensure_openvpn_on_peer_via_ssh(peer_id)
                    )
                except Exception as exc:
                    logger.error("创建后自动 SSH 装配失败 peer=%s: %s", peer_id, exc)
                    peer_remote_log.error("创建后自动 SSH 装配失败 peer=%s: %s", peer_id, exc)
                    self._notify_for_page(
                        f"自动 SSH 装配失败: {exc}",
                        type="negative",
                        multi_line=True,
                    )
                else:
                    if isinstance(data, dict) and data.get("skipped_install"):
                        suffix = "，软件安装已跳过"
                    else:
                        firewall = data.get("peer_firewall") if isinstance(data, dict) else None
                        suffix = (
                            "，对端防火墙已下发"
                            if isinstance(firewall, dict) and firewall.get("ok")
                            else ""
                        )
                    self._notify_for_page(f"自动 SSH 装配已完成{suffix}", type="positive")
                finally:
                    self._set_peer_row_busy(peer_id, False)
            elif bool(fields["masq"].value) and peer_id:
                await self._apply_peer_snat_policy_after_save(peer_id, source="创建")
            return True

        form = create_form_dialog(
            "新建对端站点",
            body=body,
            on_submit=submit,
            submit_label="创建",
            close_on_success=False,
        )
        form.dialog.props("position=right maximized")
        form.card.classes("w-[min(100vw,30rem)] h-full no-wrap overflow-y-auto")
        form.open()

    def _show_edit_dialog(self, row: dict) -> None:
        """使用统一表单编辑对端；敏感凭据不回填，仅按显式选择更新。"""

        peer_id = str(row.get("id") or "")
        if not peer_id:
            safe_notify("缺少对端 ID", type="negative")
            return

        usernames = self._peer_bind_select_usernames(exclude_peer_id=peer_id)
        current_user = str(row.get("bound_username") or "")
        if current_user and current_user not in usernames:
            usernames = sorted(set(usernames) | {current_user})

        group_options = dict(self._group_id_to_name())
        tag_options = dict(self._tag_id_to_name())
        current_mesh_tags = [
            str(value).strip()
            for value in (row.get("mesh_route_visible_tag_ids") or [])
            if str(value).strip()
        ]
        for tag_id in current_mesh_tags:
            if tag_id not in tag_options:
                tag_options[tag_id] = f"{tag_id[:8]}…（标签可能已删）"
        current_mesh = [
            str(value).strip()
            for value in (row.get("mesh_route_visible_group_ids") or [])
            if str(value).strip()
        ]
        for group_id in current_mesh:
            if group_id not in group_options:
                group_options[group_id] = f"{group_id[:8]}…（组可能已删）"

        has_saved_password = bool(str(row.get("ssh_password") or "").strip())
        has_saved_key = bool(str(row.get("ssh_private_key") or "").strip())
        saved_mode = str(row.get("ssh_auth") or "none")
        if has_saved_password:
            initial_auth_mode = "password"
        elif has_saved_key:
            initial_auth_mode = "key"
        elif saved_mode in {"none", "password", "key"}:
            initial_auth_mode = saved_mode
        else:
            initial_auth_mode = "none"

        fields: dict[str, Any] = {}

        def body() -> None:
            ui.label("基础信息").classes("section-caption")
            fields["name"] = ui.input(
                "显示名称",
                value=row.get("name") or "",
            ).classes("w-full")
            self._render_peer_user_selector(
                fields,
                usernames,
                label="绑定用户（每用户一个对端）",
                current_user=current_user,
            )
            ui.label(
                "换绑后仅刷新旧、新绑定用户会话。手动部署时请先停止旧客户端，保存后使用新 OVPN 启动；"
                "仅换绑且内网与路由范围未变时，普通客户端无需重连。"
            ).classes("section-caption")
            self._render_saved_peer_route_check(peer_id)
            fields["cidrs"] = ui.textarea(
                label="后方内网 CIDR",
                value="\n".join(str(value) for value in (row.get("lan_cidrs") or [])),
            ).classes("w-full")

            ui.label("路由策略").classes("section-caption q-mt-sm")
            self._render_mesh_route_policy(
                fields,
                group_options,
                tag_options,
                group_ids=current_mesh,
                tag_ids=current_mesh_tags,
                disabled=bool(row.get("mesh_route_push_disabled", False)),
            )
            fields["masq"] = ui.checkbox(
                "启用对端 SNAT 策略",
                value=bool(row.get("masquerade_on_peer")),
            )

            ui.label("SSH 连接").classes("section-caption q-mt-sm")
            fields["ssh_host"] = ui.input(
                "SSH 主机",
                value=row.get("ssh_host") or "",
            ).classes("w-full")
            fields["ssh_user"] = ui.input(
                "SSH 用户名",
                value=row.get("ssh_username") or "",
            ).classes("w-full")
            fields["ssh_port"] = ui.number(
                "SSH 端口",
                value=int(row.get("ssh_port") or 22),
                min=1,
                max=65535,
                step=1,
            ).classes("w-full")
            fields["ssh_auth"] = ui.select(
                options={
                    "none": "不保存对端凭据（可使用系统全局私钥）",
                    "password": "SSH 密码",
                    "key": "SSH 私钥",
                },
                label="SSH 认证",
                value=initial_auth_mode,
            ).classes("w-full")
            ui.label(
                "已保存的密码/私钥不会回显；留空表示保留，切换认证模式会清理另一类对端凭据。"
            ).classes("section-caption")

            password_box = ui.column().classes("w-full")
            with password_box:
                fields["ssh_password"] = ui.input(
                    "新 SSH 密码（留空保留已存密码）",
                    password=True,
                    password_toggle_button=True,
                ).classes("w-full")
                if has_saved_password:
                    ui.label("当前已保存 SSH 密码。").classes("section-caption")

            key_box = ui.column().classes("w-full gap-2")
            with key_box:
                if has_saved_key:
                    ui.label("当前已保存 SSH 私钥。").classes("section-caption")
                fields["ssh_key"] = ui.textarea(
                    label="新 SSH 私钥 PEM（留空保留已存私钥）",
                    placeholder="粘贴新私钥或上传文件…",
                ).classes("w-full").props('rows="5"')

                async def handle_key_upload(event) -> None:
                    try:
                        raw = await event.file.read()
                        fields["ssh_key"].set_value(raw.decode("utf-8", errors="replace"))
                        safe_notify(f"已载入私钥文件: {event.file.name}", type="positive")
                    except Exception as exc:
                        filename = getattr(event.file, "name", "")
                        logger.exception("编辑对端：读取上传私钥失败 file=%s", filename)
                        safe_notify(f"读取上传失败 ({filename}): {exc}", type="negative")
                        raise RuntimeError(f"读取上传私钥失败: {exc}") from exc

                ui.upload(
                    label="或上传私钥文件",
                    on_upload=handle_key_upload,
                    auto_upload=True,
                    max_files=1,
                ).props('accept=".pem,.key,text/plain,*"').classes("w-full")
                fields["ssh_key_passphrase"] = ui.input(
                    "新私钥口令（留空保留已存口令）",
                    password=True,
                    password_toggle_button=True,
                ).classes("w-full")

            def sync_auth_fields() -> None:
                mode = str(fields["ssh_auth"].value or "none")
                password_box.set_visibility(mode == "password")
                key_box.set_visibility(mode == "key")

            fields["ssh_auth"].on_value_change(lambda _event: sync_auth_fields())
            sync_auth_fields()

            ui.label("远端运行参数").classes("section-caption q-mt-sm")
            fields["ssh_openvpn_binary"] = ui.input(
                "远端 openvpn 路径（可选）",
                value=str(row.get("ssh_openvpn_binary") or ""),
                placeholder="留空则 PATH 探测",
            ).classes("w-full")
            fields["auto_install"] = ui.checkbox(
                "保存后自动装配",
                value=bool(row.get("auto_install_on_peer")),
            )

        async def submit() -> bool:
            name = str(fields["name"].value or "").strip()
            if not name:
                safe_notify("请填写显示名称", type="warning")
                return False
            username = str(fields["user"].value or "").strip()
            if not username:
                safe_notify("请选择绑定用户", type="warning")
                return False

            auth_mode = str(fields["ssh_auth"].value or "none")
            payload: dict[str, Any] = {
                "name": name,
                "bound_username": username,
                "lan_cidrs": _parse_lan_cidrs_text(fields["cidrs"].value or ""),
                "mesh_route_push_disabled": bool(fields["mesh_route_push_disabled"].value),
                "mesh_route_visible_group_ids": [
                    str(value).strip()
                    for value in (fields["mesh"].value or [])
                    if str(value).strip()
                ],
                "mesh_route_visible_tag_ids": [
                    str(value).strip()
                    for value in (fields["mesh_tags"].value or [])
                    if str(value).strip()
                ],
                "ssh_host": str(fields["ssh_host"].value or "").strip(),
                "ssh_username": str(fields["ssh_user"].value or "").strip(),
                "ssh_port": int(fields["ssh_port"].value or 22),
                "ssh_openvpn_binary": str(fields["ssh_openvpn_binary"].value or "").strip(),
                "ssh_auth": auth_mode,
                "masquerade_on_peer": bool(fields["masq"].value),
                "auto_install_on_peer": bool(fields["auto_install"].value),
            }

            if payload["ssh_host"] and not payload["ssh_username"]:
                safe_notify("填写 SSH 主机后必须同时填写 SSH 用户名", type="warning")
                return False

            if auth_mode == "none":
                payload["ssh_password"] = ""
                payload["ssh_private_key"] = ""
                payload["ssh_private_key_passphrase"] = ""
            elif auth_mode == "password":
                payload["ssh_private_key"] = ""
                payload["ssh_private_key_passphrase"] = ""
                new_password = str(fields["ssh_password"].value or "").strip()
                if new_password:
                    payload["ssh_password"] = new_password
                elif not has_saved_password:
                    safe_notify("请选择密码认证时需要填写 SSH 密码", type="warning")
                    return False
            elif auth_mode == "key":
                payload["ssh_password"] = ""
                new_key = str(fields["ssh_key"].value or "").strip()
                new_passphrase = str(fields["ssh_key_passphrase"].value or "").strip()
                if new_key:
                    payload["ssh_private_key"] = new_key
                    payload["ssh_private_key_passphrase"] = new_passphrase
                elif not has_saved_key:
                    safe_notify("请选择私钥认证时需要填写或上传 SSH 私钥", type="warning")
                    return False
                elif new_passphrase:
                    payload["ssh_private_key_passphrase"] = new_passphrase

            try:
                updated = await run.io_bound(lambda: self.peer_service.update(peer_id, payload))
            except (ValueError, RuntimeError) as exc:
                logger.error("更新对端失败: %s", exc)
                safe_notify(str(exc), type="negative")
                return False

            form.close()
            rebind = updated.get("rebind") if isinstance(updated, dict) else None
            if rebind:
                failures = rebind["session_failures"]
                message = (
                    f"已换绑：{rebind['old_username']} → {rebind['new_username']}。"
                    "请使用新 OVPN 启动或重连对端客户端。"
                )
                if failures:
                    message += " 未确认会话刷新：" + "、".join(failures) + "；请手动停止并重连。"
                elif not rebind["mesh_routes_changed"]:
                    message += " 普通客户端无需重连。"
                if rebind["mesh_routes_changed"]:
                    message += " Mesh 路由有变化，受影响的客户端需重连。"
                self._notify_for_page(message, type="warning" if failures else "positive", multi_line=True)
            else:
                self._notify_for_page("已保存；Mesh / CCD 变更需重连生效。", type="positive")
            self._refresh_list()

            if bool(fields["auto_install"].value):
                self._set_peer_row_busy(peer_id, True)
                try:
                    data = await run.io_bound(
                        lambda: self.peer_service.ensure_openvpn_on_peer_via_ssh(peer_id)
                    )
                except Exception as exc:
                    logger.error("编辑后自动 SSH 装配失败 peer=%s: %s", peer_id, exc)
                    peer_remote_log.error("编辑后自动 SSH 装配失败 peer=%s: %s", peer_id, exc)
                    self._notify_for_page(
                        f"自动 SSH 装配失败: {exc}",
                        type="negative",
                        multi_line=True,
                    )
                else:
                    if isinstance(data, dict) and data.get("skipped_install"):
                        suffix = "，软件安装已跳过"
                    else:
                        firewall = data.get("peer_firewall") if isinstance(data, dict) else None
                        suffix = (
                            "，对端防火墙已下发"
                            if isinstance(firewall, dict) and firewall.get("ok")
                            else ""
                        )
                    self._notify_for_page(f"自动 SSH 装配已完成{suffix}", type="positive")
                finally:
                    self._set_peer_row_busy(peer_id, False)
            elif bool(fields["masq"].value):
                await self._apply_peer_snat_policy_after_save(peer_id, source="编辑")
            return True

        form = create_form_dialog(
            "编辑对端站点",
            body=body,
            on_submit=submit,
            submit_label="保存",
            close_on_success=False,
        )
        form.dialog.props("position=right maximized")
        form.card.classes("w-[min(100vw,30rem)] h-full no-wrap overflow-y-auto")
        form.open()

    def _confirm_delete(self, row: dict) -> None:
        pid = str(row.get("id") or "")
        name = str(row.get("name") or pid)

        def do_delete() -> None:
            try:
                self.peer_service.delete(pid)
            except Exception as exc:
                logger.error("删除对端失败: %s", exc, exc_info=True)
                safe_notify(str(exc), type="negative")
                return
            safe_notify("已删除对端实例", type="positive")
            self._refresh_list()

        confirm_dialog.show(
            title="删除对端",
            message=f"确定删除对端「{name}」？",
            impact="会清理 CCD、中心转发关系及远端 iptables。远端 SSH 清理失败或本地同步失败时会中止删除，并尽力恢复本地配置。",
            object_count=1,
            danger_level="danger",
            on_confirm=do_delete,
        )
