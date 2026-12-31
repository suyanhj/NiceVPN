# -*- coding: utf-8 -*-
"""对端 update：仅当 LAN/中心策略/mesh 可见性等语义变化时才刷 iptables/CCD/mesh"""

import os as _real_os
from unittest.mock import patch

import pytest

from app.services.peer_instance import service as peer_mod
from app.services.peer_instance.service import PeerService


class PeerOsStub:
    """仅占位 ``os.name``，其余委托真实 ``os``，避免改写全局 ``os.name`` 导致 pathlib/pytest 异常。"""

    def __init__(self, plat_name: str):
        object.__setattr__(self, "name", plat_name)

    def __getattr__(self, item: str):
        return getattr(_real_os, item)


def _patch_peer_os(monkeypatch, plat_name: str) -> None:
    monkeypatch.setattr(peer_mod, "os", PeerOsStub(plat_name))


@pytest.fixture()
def isolated_peers():
    """SQLite 由全局 pytest fixture 按测试隔离。"""
    yield


def _mk_row(**kwargs) -> dict:
    base = {
        "id": "p1",
        "name": "site",
        "bound_username": "alice",
        "lan_cidrs": ["10.1.0.0/24"],
        "mesh_route_visible_group_ids": [],
        "center_forward_enabled": True,
        "center_forward_priority": 500_000,
        "center_forward_protocol": "all",
        "center_forward_dest_ip": "",
        "center_forward_dest_port": "",
        "center_forward_rule_description": "",
        "ssh_host": "1.2.3.4",
        "ssh_username": "root",
        "ssh_port": 22,
        "ssh_auth": "none",
        "ssh_password": "",
        "ssh_private_key": "",
        "ssh_private_key_passphrase": "",
        "ssh_openvpn_binary": "",
        "masquerade_on_peer": False,
        "auto_install_on_peer": False,
        "created_at": "t0",
        "updated_at": "t0",
    }
    base.update(kwargs)
    return base


def test_update_ssh_only_skips_mesh_ccd_iptables(monkeypatch, isolated_peers):
    _patch_peer_os(monkeypatch, "nt")
    row = _mk_row(id="p1")
    svc = PeerService()
    with patch.object(svc, "_apply_ccd_and_vpn_forward"), patch.object(svc, "sync_all_mesh_push_routes_in_ccd"):
        svc.create(dict(row))
    with patch("app.services.firewall.rule_service.FirewallRuleService") as m_fw_cls, patch.object(
        svc, "_merge_ccd"
    ) as m_merge, patch.object(svc, "sync_all_mesh_push_routes_in_ccd") as m_mesh:
        svc.update("p1", {"ssh_host": "9.9.9.9"})
        m_fw_cls.assert_not_called()
        m_merge.assert_not_called()
        m_mesh.assert_not_called()


def test_update_mesh_groups_triggers_mesh_only(monkeypatch, isolated_peers):
    row = _mk_row(id="p1", mesh_route_visible_group_ids=["g1"])
    svc = PeerService()
    with patch.object(svc, "_apply_ccd_and_vpn_forward"), patch.object(svc, "sync_all_mesh_push_routes_in_ccd"):
        svc.create(dict(row))

    _patch_peer_os(monkeypatch, "posix")
    with patch("app.services.firewall.rule_service.FirewallRuleService") as m_fw_cls, patch.object(
        svc, "_merge_ccd"
    ) as m_merge, patch.object(svc, "sync_all_mesh_push_routes_in_ccd") as m_mesh:
        svc.update("p1", {"mesh_route_visible_group_ids": ["g2"]})
        m_fw_cls.assert_not_called()
        m_merge.assert_not_called()
        m_mesh.assert_called_once()


def test_update_lan_triggers_all(monkeypatch, isolated_peers):
    row = _mk_row(id="p1")
    svc = PeerService()
    with patch.object(svc, "_apply_ccd_and_vpn_forward"), patch.object(svc, "sync_all_mesh_push_routes_in_ccd"):
        svc.create(dict(row))

    _patch_peer_os(monkeypatch, "posix")
    with patch("app.services.firewall.rule_service.FirewallRuleService") as m_fw_cls, patch.object(
        svc, "_merge_ccd"
    ) as m_merge, patch.object(svc, "sync_all_mesh_push_routes_in_ccd") as m_mesh:
        svc.update("p1", {"lan_cidrs": ["10.99.0.0/24"]})
        m_fw_cls.return_value.refresh_vpn_forward_only.assert_called_once()
        m_merge.assert_called_once()
        m_mesh.assert_called_once()



def test_update_mesh_tags_triggers_mesh_only(monkeypatch, isolated_peers):
    row = _mk_row(id="p1", mesh_route_visible_tag_ids=["tag-a"])
    svc = PeerService()
    with patch.object(svc, "_apply_ccd_and_vpn_forward"), patch.object(svc, "sync_all_mesh_push_routes_in_ccd"):
        svc.create(dict(row))

    _patch_peer_os(monkeypatch, "posix")
    with patch("app.services.firewall.rule_service.FirewallRuleService") as m_fw_cls, patch.object(
        svc, "_merge_ccd"
    ) as m_merge, patch.object(svc, "sync_all_mesh_push_routes_in_ccd") as m_mesh:
        svc.update("p1", {"mesh_route_visible_tag_ids": ["tag-b"]})
        m_fw_cls.assert_not_called()
        m_merge.assert_not_called()
        m_mesh.assert_called_once()


def test_update_mesh_push_disabled_triggers_mesh_only(monkeypatch, isolated_peers):
    row = _mk_row(id="p1", mesh_route_visible_group_ids=["g1"],
                  mesh_route_visible_tag_ids=["tag-a"])
    svc = PeerService()
    with patch.object(svc, "_apply_ccd_and_vpn_forward"), patch.object(
        svc, "sync_all_mesh_push_routes_in_ccd"
    ):
        svc.create(dict(row))

    _patch_peer_os(monkeypatch, "posix")
    with patch("app.services.firewall.rule_service.FirewallRuleService") as m_fw_cls, patch.object(
        svc, "_merge_ccd"
    ) as m_merge, patch.object(svc, "sync_all_mesh_push_routes_in_ccd") as m_mesh:
        updated = svc.update("p1", {"mesh_route_push_disabled": True})
        m_mesh.assert_called_once()
        m_merge.assert_not_called()
        m_fw_cls.assert_not_called()
    assert updated["mesh_route_push_disabled"] is True
    assert updated["mesh_route_visible_group_ids"] == ["g1"]
    assert updated["mesh_route_visible_tag_ids"] == ["tag-a"]


@pytest.fixture()
def rebind_peer(monkeypatch, tmp_path):
    """真实 CCD + 临时 SQLite，网络会话和防火墙接口由各用例隔离。"""
    from app.services.user.crud import UserService
    from app.services.peer_instance.ccd_merge import merge_peer_block_into_ccd

    ccd = tmp_path / "ccd"
    ccd.mkdir()
    monkeypatch.setattr(peer_mod, "CCD_DIR", ccd)
    monkeypatch.setattr(peer_mod, "fix_path_for_openvpn_shared_data", lambda _path: None)
    monkeypatch.setattr(
        UserService, "get", lambda _self, username: {"username": username, "status": "active"},
    )
    old = ccd / "alice"
    new = ccd / "bob"
    ordinary = ccd / "ordinary"
    old.write_text(
        merge_peer_block_into_ccd("ifconfig-push 10.255.0.2 255.255.0.0\n", "p1", ["10.1.0.0/24"]),
        encoding="utf-8",
    )
    new.write_text("ifconfig-push 10.255.0.3 255.255.0.0\n", encoding="utf-8")
    ordinary.write_text('push "route 10.1.0.0 255.255.255.0"\n', encoding="utf-8")
    svc = PeerService()
    svc.store.upsert_peer(_mk_row())
    return svc, old, new, ordinary


def test_rebind_transfers_ccd_then_refreshes_only_old_and_new_sessions(monkeypatch, rebind_peer):
    svc, old, new, ordinary = rebind_peer
    ordinary_before = ordinary.read_bytes()
    calls = []

    def kick(_self, username):
        assert svc.get("p1")["bound_username"] == "bob"
        assert "iroute" not in old.read_text(encoding="utf-8")
        assert "iroute 10.1.0.0 255.255.255.0" in new.read_text(encoding="utf-8")
        calls.append(username)
        return True

    monkeypatch.setattr("app.services.user.crud.UserService.kick_offline", kick)
    _patch_peer_os(monkeypatch, "posix")
    with patch("app.services.firewall.rule_service.FirewallRuleService") as fw, patch.object(
        svc, "sync_all_mesh_push_routes_in_ccd"
    ) as mesh:
        updated = svc.update("p1", {"bound_username": "bob"})
        fw.assert_not_called()
        mesh.assert_not_called()

    assert calls == ["alice", "bob"]
    assert updated["rebind"]["session_failures"] == []
    assert updated["rebind"]["mesh_routes_changed"] is False
    assert "ifconfig-push 10.255.0.3" in new.read_text(encoding="utf-8")
    assert ordinary.read_bytes() == ordinary_before
    assert "rebind" not in svc.get("p1")


def test_rebind_ccd_failure_rolls_back_before_any_session_refresh(monkeypatch, rebind_peer):
    svc, old, new, ordinary = rebind_peer
    snapshots = {path: path.read_bytes() for path in (old, new, ordinary)}
    with patch.object(svc, "_merge_ccd", side_effect=RuntimeError("write failed")), patch(
        "app.services.user.crud.UserService.kick_offline"
    ) as kick:
        with pytest.raises(RuntimeError, match="write failed"):
            svc.update("p1", {"bound_username": "bob"})
        kick.assert_not_called()

    assert svc.get("p1")["bound_username"] == "alice"
    assert all(path.read_bytes() == content for path, content in snapshots.items())


def test_rebind_session_refresh_failure_keeps_committed_binding_and_reports_warning(rebind_peer):
    svc, old, new, _ordinary = rebind_peer
    with patch("app.services.user.crud.UserService.kick_offline", side_effect=[False, True]) as kick:
        updated = svc.update("p1", {"bound_username": "bob"})
    assert kick.call_count == 2
    assert updated["rebind"]["session_failures"] == ["alice"]
    assert svc.get("p1")["bound_username"] == "bob"
    assert "iroute" not in old.read_text(encoding="utf-8")
    assert "iroute" in new.read_text(encoding="utf-8")


@pytest.mark.parametrize("bad_ccd", ["", "disable\nifconfig-push 10.255.0.3 255.255.0.0\n"])
def test_rebind_rejects_unusable_target_before_changing_old_ccd(rebind_peer, bad_ccd):
    svc, old, new, _ordinary = rebind_peer
    before = old.read_bytes()
    new.write_text(bad_ccd, encoding="utf-8")
    with patch("app.services.user.crud.UserService.kick_offline") as kick:
        with pytest.raises(ValueError, match="CCD"):
            svc.update("p1", {"bound_username": "bob"})
        kick.assert_not_called()
    assert svc.get("p1")["bound_username"] == "alice"
    assert old.read_bytes() == before


def test_rebind_rejects_inactive_target_before_writing(rebind_peer):
    svc, old, _new, _ordinary = rebind_peer
    before = old.read_bytes()
    with patch("app.services.user.crud.UserService.get", return_value={"status": "disabled"}), patch(
        "app.services.user.crud.UserService.kick_offline"
    ) as kick:
        with pytest.raises(ValueError, match="未启用"):
            svc.update("p1", {"bound_username": "bob"})
        kick.assert_not_called()
    assert svc.get("p1")["bound_username"] == "alice"
    assert old.read_bytes() == before


def test_inspect_route_binding_uses_runtime_cidr_owner_not_only_online_user(rebind_peer):
    svc, _old, _new, _ordinary = rebind_peer
    statuses = {
        "server": {
            "clients": [{"common_name": "alice"}, {"common_name": "bob"}],
            "routing_table": [
                {"virtual_address": "10.255.0.2", "common_name": "alice"},
                {"virtual_address": "10.1.0.0/24", "common_name": "bob"},
            ],
            "routing_table_available": True,
            "status_updated_at": "2026-12-31 12:00:00",
        },
        "offline": {"clients": [], "routing_table_available": False},
    }
    with patch(
        "app.services.openvpn.instance.iter_all_openvpn_instance_names",
        return_value=["server", "offline"],
    ), patch("app.services.openvpn.instance.get_status", side_effect=statuses.__getitem__):
        report = svc.inspect_route_binding("p1")
    assert report["username"] == "alice"
    assert report["instances"][0]["online"] is True
    assert report["instances"][0]["owners"] == {"10.1.0.0/24": ["bob"]}
    assert report["instances"][1]["available"] is False
