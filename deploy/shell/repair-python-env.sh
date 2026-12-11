#!/usr/bin/env bash
# Repair a project venv whose uv-managed interpreter is hidden by ProtectHome.
set -Eeuo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/deploy/shell/python-runtime.sh"
cd "$ROOT_DIR"
log() { printf '[NiceVPN] %s\n' "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }

[[ $# -eq 0 ]] || fail "用法: bash deploy/shell/repair-python-env.sh"
venv="$ROOT_DIR/.venv"
if [[ ! -d "$venv" ]]; then
    nicevpn_select_python "$ROOT_DIR" || exit 1
    target="$(readlink -f "$PYTHON_BIN")"
    case "$target" in
        /root/*|/home/*|/run/user/*) fail "Python 位于受限目录，请先创建可供系统服务访问的 .venv" ;;
        *) log "系统 Python 正常，无需迁移：$target"; exit 0 ;;
    esac
fi
[[ ! -L "$venv" ]] || fail "不自动迁移符号链接形式的 .venv"
target="$(readlink -f "$venv/bin/python" || true)"
# A broken link may still be recoverable from uv's pyvenv.cfg.
if [[ -z "$target" || ! -x "$target" ]]; then
    home="$(sed -n 's/^home = //p' "$venv/pyvenv.cfg" | head -n 1)"
    target="$home/python"
fi
case "$target" in
    /root/*|/home/*|/run/user/*) ;;
    *) nicevpn_python_supported "$venv/bin/python" || fail "虚拟环境不可用或 Python 低于 3.10，请手动检查"
       log "Python 环境正常，无需迁移：$target"; exit 0 ;;
esac
case "$target" in
    */uv/python/cpython-*/bin/*) ;;
    *) fail "受限目录中的非标准 uv Python，不自动迁移：$target" ;;
esac
case "$ROOT_DIR" in /root|/root/*|/home|/home/*|/run/user/*) fail "项目本身位于受限目录，请先迁移项目" ;; esac
command -v uv >/dev/null || fail "未找到 uv"
[[ -f requirements.txt ]] || fail "缺少 requirements.txt"
runtime="$(basename "$(dirname "$(dirname "$target")")")"
version="${runtime#cpython-}"
version="${version%%-*}"
[[ "$version" =~ ^3\.[0-9]+\.[0-9]+$ ]] || fail "无法识别 Python 版本：$runtime"
(( $(cut -d. -f2 <<< "$version") >= 10 )) || fail "要求 Python >= 3.10"
export UV_PYTHON_INSTALL_DIR=/opt/uv-python
unset VIRTUAL_ENV CONDA_PREFIX UV_PROJECT_ENVIRONMENT
log "安装公共 Python 运行时：$version"
uv python install --no-bin "$version"
base="$UV_PYTHON_INSTALL_DIR/$runtime/bin/python"
nicevpn_python_supported "$base" || fail "公共 Python 不可用：$base"
backup="$(mktemp -d "$ROOT_DIR/.venv-backup.XXXXXX")"
rmdir "$backup"
mv "$venv" "$backup"
rollback() {
    local rc=$?
    if (( rc != 0 )); then
        rm -rf -- "$venv"
        mv -- "$backup" "$venv"
        log "修复失败，已恢复原虚拟环境"
    fi
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
uv venv --python "$base" "$venv"
uv pip install --python "$venv/bin/python" -r requirements.txt
nicevpn_python_supported "$venv/bin/python" || fail "新环境验证失败"
uv pip check --python "$venv/bin/python"
trap - EXIT INT TERM
log "修复成功：$(readlink -f "$venv/bin/python")"
log "原环境保留于：$backup"
log "请重新连接 VPN 验证，并在方便时重启 openvpn-mgmt.service；确认正常后删除备份。"
