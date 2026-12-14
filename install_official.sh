#!/usr/bin/env bash
# 1Panel 官方版本化安装器 —— 把「官方一键脚本只能装 latest」这件事补上
#
#   sudo bash install_official.sh --auto                 # 装 Mod 支持的最高官方版本
#   sudo bash install_official.sh --version v2.6.0       # 指定官方版本（全新装）
#   sudo bash install_official.sh --version v2.6.0 --keep-data   # 已装：只换二进制，数据全保留
#   sudo bash install_official.sh --version v2.6.0 --fresh       # 已装：卸载后全新装
#   sudo bash install_official.sh --version v2.6.0 --mode dev    # 走 dev 通道的包
#
# 为什么需要它：官方 quick_start.sh 的版本号是 `VERSION=$(curl .../stable/latest)`，
# 没有参数、环境变量也覆盖不了；而 Mod 的 install.sh 有版本守卫，只接受 SUPPORTED.json
# 里 published 的官方版本。所以正确顺序是「先按 Mod 支持的版本装官方，再打 Mod」，
# 而不是装了官方 latest 再指望 Mod 跟得上。
#
# 本脚本只下载官方公开包并校验官方 checksums.txt，不修改官方包内容；
# 打 Mod 请随后运行 quick_start.sh。
set -euo pipefail

REPO="${REPO:-crossgg/1panel-mod}"
FALLBACK_VERSION="v2.6.0"      # SUPPORTED.json 取不到时的兜底
CORE_BIN="/usr/local/bin/1panel-core"
AGENT_BIN="/usr/local/bin/1panel-agent"
PCTL_BIN="/usr/local/bin/1pctl"

VERSION=""
MODE="stable"
EDITION=""
KEEP_DATA=0
FRESH=0
WIPE_DATA=0
ALLOW_DOWNGRADE=0
DRY_RUN=0
PASS_ARGS=()

log()  { printf '\033[1;34m[official]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'USAGE'
用法: install_official.sh [选项]

  --auto                 安装 Mod 支持的最高官方版本（读仓库 SUPPORTED.json 的 published 条目）
  --version <tag>        明确指定官方版本，例如 v2.6.0
  --mode <stable|dev>    取包的通道，默认 stable（dev 通道会带动 alpha 包，慎用）
  --edition <intl|cn>    发行版：intl=resource.1panel.pro，cn=resource.fit2cloud.com
                         默认沿用已装面板的 PANEL_EDITION，未装则为 intl

  --keep-data            已装时只替换 core/agent 二进制（等价面板内升级），数据全保留
  --fresh                已装时先 `1pctl uninstall` 再全新安装
  --wipe-data            配合 --fresh：连 /opt/1panel 数据一起删（危险）
  --allow-downgrade      允许安装比当前更低的版本（默认拒绝）

  --dry-run              只解析版本并下载校验，不改动系统（不需要 root）
  --port/--entrance/--username/--password/--install-dir <值>
                         透传给官方 install.sh（仅全新安装时生效）

  -h, --help             显示帮助
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --auto)            VERSION="auto"; shift ;;
        --version)         VERSION="${2:-}"; shift 2 ;;
        --mode)            MODE="${2:-}"; shift 2 ;;
        --edition)         EDITION="${2:-}"; shift 2 ;;
        --keep-data)       KEEP_DATA=1; shift ;;
        --fresh)           FRESH=1; shift ;;
        --wipe-data)       WIPE_DATA=1; shift ;;
        --allow-downgrade) ALLOW_DOWNGRADE=1; shift ;;
        --dry-run)         DRY_RUN=1; shift ;;
        --port|--entrance|--username|--password|--install-dir)
            PASS_ARGS+=("$1" "${2:-}"); shift 2 ;;
        -h|--help)         usage; exit 0 ;;
        *) die "未知参数: $1（用 --help 查看用法）" ;;
    esac
done

[[ "$MODE" == "stable" || "$MODE" == "dev" ]] || die "--mode 只能是 stable 或 dev"
if [[ $KEEP_DATA -eq 1 && $FRESH -eq 1 ]]; then die "--keep-data 与 --fresh 不能同时使用"; fi
if [[ $WIPE_DATA -eq 1 && $FRESH -eq 0 ]]; then die "--wipe-data 必须配合 --fresh"; fi
if [[ $DRY_RUN -eq 0 ]]; then
    [[ ${EUID:-1} -eq 0 ]] || die "请用 root 执行（sudo bash install_official.sh ...）"
fi
for bin in curl tar sha256sum; do
    command -v "$bin" >/dev/null 2>&1 || die "缺少 ${bin}"
done

case "$(uname -m)" in
    x86_64|amd64)  ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    armv7l)        ARCH="armv7" ;;
    ppc64le)       ARCH="ppc64le" ;;
    s390x)         ARCH="s390x" ;;
    riscv64)       ARCH="riscv64" ;;
    *) die "暂不支持的架构 $(uname -m)" ;;
esac

# ---------------------------------------------------------------- 已装状态与发行版
INSTALLED=0
CUR_VER=""
if [[ -f "$CORE_BIN" && -f "$AGENT_BIN" ]]; then
    INSTALLED=1
    CUR_VER="$(1pctl version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
fi
if [[ -z "$EDITION" ]]; then
    if [[ -f "$PCTL_BIN" ]]; then
        EDITION="$(grep -m1 '^PANEL_EDITION=' "$PCTL_BIN" 2>/dev/null | sed 's/^PANEL_EDITION=//;s/["'\'']//g' || true)"
    fi
    [[ -z "$EDITION" ]] && EDITION="intl"
fi
case "$EDITION" in
    intl) REPO_URL="https://resource.1panel.pro/v2" ;;
    cn)   REPO_URL="https://resource.fit2cloud.com/1panel/package/v2" ;;
    *) die "--edition 只能是 intl 或 cn（当前：$EDITION）" ;;
esac

# ---------------------------------------------------------------- 选版本
resolve_supported() {
    local tmp
    tmp="$(mktemp /tmp/1panel-sup.XXXXXX)"
    local urls=("https://raw.githubusercontent.com/${REPO}/main/SUPPORTED.json")
    urls+=("https://v4.gh-proxy.org/https://raw.githubusercontent.com/${REPO}/main/SUPPORTED.json")
    urls+=("https://gh-proxy.com/https://raw.githubusercontent.com/${REPO}/main/SUPPORTED.json")
    local u
    for u in "${urls[@]}"; do
        if curl -fsSL --connect-timeout 8 --max-time 20 "$u" -o "$tmp" 2>/dev/null && [[ $(head -c 1 "$tmp") == "{" ]]; then
            python3 - "$tmp" <<'PYX' 2>/dev/null || true
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for r in d.get("releases", []):
    if r.get("status", "published") == "published":
        for v in r.get("upstream", []):
            print(v)
PYX
            rm -f "$tmp"; return 0
        fi
    done
    rm -f "$tmp"; return 1
}

if [[ "$VERSION" == "auto" ]]; then
    command -v python3 >/dev/null 2>&1 || die "--auto 需要 python3 解析 SUPPORTED.json"
    supported="$(resolve_supported || true)"
    if [[ -n "$supported" ]]; then
        VERSION="$(printf '%s\n' "$supported" | sort -V | uniq | tail -1)"
        log "Mod 已发布支持的官方版本：$(printf '%s' "$supported" | tr '\n' ' ')"
    else
        VERSION="$FALLBACK_VERSION"
        warn "SUPPORTED.json 读取失败，回退到 ${VERSION}"
    fi
fi
[[ -n "$VERSION" ]] || die "必须指定 --version <tag> 或 --auto"
[[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+ ]] || die "版本号格式不对：$VERSION（应形如 v2.6.0）"

# 降级保护
ver_lt() { # $1 < $2 ?
    [[ "$1" == "$2" ]] && return 1
    [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" == "$1" ]]
}
if [[ $INSTALLED -eq 1 && -n "$CUR_VER" && $ALLOW_DOWNGRADE -eq 0 ]] && ver_lt "$VERSION" "$CUR_VER"; then
    die "目标 ${VERSION} 低于当前 ${CUR_VER}；确认要降级请加 --allow-downgrade"
fi
if [[ $INSTALLED -eq 1 && "$CUR_VER" == "$VERSION" && $FRESH -eq 0 ]]; then
    log "当前已是 ${VERSION}，无需处理（要强制重装请加 --fresh）"
    exit 0
fi

# ---------------------------------------------------------------- 规划动作
if [[ $INSTALLED -eq 0 ]]; then
    PLAN="install"
elif [[ $FRESH -eq 1 ]]; then
    PLAN="fresh"
elif [[ $KEEP_DATA -eq 1 ]]; then
    PLAN="keep-data"
else
    cat >&2 <<EOF
检测到已安装 1Panel${CUR_VER:+（${CUR_VER}）}，官方 install.sh 会拒绝重复执行。请二选一：

  --keep-data   只替换 core/agent 二进制（等价面板内升级），db/conf/网站/应用数据全部保留
  --fresh       先 1pctl uninstall 再全新安装（数据默认保留，加 --wipe-data 才删）

EOF
    exit 2
fi

log "架构 ${ARCH} · 通道 ${MODE} · 发行版 ${EDITION} · 目标 ${VERSION} · 模式 ${PLAN}"
if [[ -n "$CUR_VER" ]]; then log "当前版本 ${CUR_VER}"; fi

# ---------------------------------------------------------------- 下载与校验
PKG="1panel-${VERSION}-linux-${ARCH}.tar.gz"
PKG_URL="${REPO_URL}/${MODE}/${VERSION}/release/${PKG}"
SUMS_URL="${REPO_URL}/${MODE}/${VERSION}/release/checksums.txt"
TMP="$(mktemp -d /tmp/1panel-official.XXXXXX)"
cleanup() { [[ $KEEP_TMP -eq 1 ]] || rm -rf "$TMP"; }
KEEP_TMP=0
trap cleanup EXIT

log "下载 ${PKG_URL}"
expected="$(curl -fsSL --connect-timeout 10 --max-time 60 "$SUMS_URL" 2>/dev/null | grep " ${PKG}\$" | awk '{print $1}' || true)"
[[ -n "$expected" ]] || die "没取到官方 checksums.txt 里 ${PKG} 的哈希，拒绝继续；该版本/通道可能不存在（stable 与 dev 的版本并不相同）"

# 当前目录已有同名包且哈希一致时直接复用，省一次 75MB 下载
if [[ -f "$PWD/$PKG" ]] && [[ "$(sha256sum "$PWD/$PKG" | awk '{print $1}')" == "$expected" ]]; then
    cp -f "$PWD/$PKG" "$TMP/$PKG"
    log "复用本目录已校验的 ${PKG}"
else
    curl -fSL --connect-timeout 10 --max-time 900 --retry 2 -o "$TMP/$PKG" "$PKG_URL" \
        || die "下载失败：该版本/通道可能不存在（stable 与 dev 通道的版本并不相同）"
fi
actual="$(sha256sum "$TMP/$PKG" | awk '{print $1}')"
[[ "$actual" == "$expected" ]] || die "SHA256 不匹配（期望 ${expected}，实际 ${actual}）"
log "SHA256 校验通过"

tar -tzf "$TMP/$PKG" >/dev/null || die "tar 完整性检查失败"
tar -xzf "$TMP/$PKG" -C "$TMP"
SRC="$TMP/1panel-${VERSION}-linux-${ARCH}"
[[ -f "$SRC/1panel-core" && -f "$SRC/1panel-agent" && -f "$SRC/install.sh" ]] || die "包内容不完整：$SRC"
if grep -aqm1 'mode: dev' "$SRC/1panel-core" 2>/dev/null; then
    warn "该包是 dev 模式构建：面板「关于 → 更新」将只查 dev 通道（可能提示 alpha 版本）"
fi

if [[ $DRY_RUN -eq 1 ]]; then
    KEEP_TMP=1
    log "dry-run 结束，未改动系统。包已留在：$SRC"
    exit 0
fi

# ---------------------------------------------------------------- 备份（仅已装）
BASE_DIR="/opt"
if [[ -f "$PCTL_BIN" ]]; then
    b="$(grep -m1 '^BASE_DIR=' "$PCTL_BIN" 2>/dev/null | sed 's/^BASE_DIR=//;s/["'\'']//g' || true)"
    if [[ -n "$b" ]]; then BASE_DIR="$b"; fi
fi
backup_installed() {
    local stamp dst
    stamp="$(date +%Y%m%d-%H%M%S)"
    dst="/root/1panel-upgrade-${stamp}"
    mkdir -p "$dst"
    cp -a "$CORE_BIN" "$dst/1panel-core"
    cp -a "$AGENT_BIN" "$dst/1panel-agent"
    if [[ -f "$PCTL_BIN" ]]; then cp -a "$PCTL_BIN" "$dst/1pctl"; fi
    if [[ -d "$BASE_DIR/1panel/db" ]]; then cp -a "$BASE_DIR/1panel/db" "$dst/db"; fi
    [[ -f "$PCTL_BIN" ]] && grep -m1 '^PANEL_EDITION=' "$PCTL_BIN" > "$dst/edition" 2>/dev/null || true
    log "已备份到 $dst（回滚：把 core/agent 拷回 /usr/local/bin 并用 db 覆盖 ${BASE_DIR}/1panel/db）"
    BACKUP_DIR="$dst"
}

# ---------------------------------------------------------------- 全新安装
do_install() {
    echo "$EDITION" > "$SRC/.selected_edition"
    log "调用官方 install.sh（edition=${EDITION}）"
    ( cd "$SRC" && bash ./install.sh -y ${PASS_ARGS[@]+"${PASS_ARGS[@]}"} )
}

# stable 模式下 core 的版本号来自 /usr/local/bin/1pctl 的 ORIGINAL_VERSION
# （见上游 core/init/viper/viper.go：只有 mode=dev 才读 /opt/1panel/conf/app.yaml）。
# --keep-data 故意不替换 1pctl，所以必须改这一行；否则 core 启动时 init/hook 会把
# settings.SystemVersion 强制改回 1pctl 里的旧版本号（实测 v2.5.1 反复覆盖 v2.6.0）。
set_ctl_version() {
    local ver="$1"
    if [[ ! -f "$PCTL_BIN" ]]; then
        warn "找不到 ${PCTL_BIN}，跳过 ORIGINAL_VERSION 同步"
        return 0
    fi
    if grep -q '^ORIGINAL_VERSION=' "$PCTL_BIN"; then
        sed -i "s/^ORIGINAL_VERSION=.*/ORIGINAL_VERSION=${ver}/" "$PCTL_BIN"
        log "1pctl ORIGINAL_VERSION -> ${ver}"
    else
        warn "${PCTL_BIN} 里没有 ORIGINAL_VERSION，跳过"
    fi
}

# SystemVersion 由官方升级流程（upgrade.go）写入；换二进制不走那条路，必须自己校正
set_system_version() {
    local ver="$1"
    if ! command -v python3 >/dev/null 2>&1; then
        warn "没有 python3，跳过 SystemVersion 校正（面板版本号可能仍显示旧值）"
        return 0
    fi
    python3 - "$BASE_DIR" "$ver" <<'PYSQL' || warn "SystemVersion 校正失败，可手工改 settings 表"
import os, sqlite3, sys
base, ver = sys.argv[1], sys.argv[2]
for db in (os.path.join(base, "1panel/db/core.db"), os.path.join(base, "1panel/db/agent.db")):
    if not os.path.isfile(db):
        continue
    try:
        con = sqlite3.connect(db)
        con.execute("update settings set value=? where key='SystemVersion'", (ver,))
        con.commit(); con.close()
        print("  SystemVersion -> %s (%s)" % (ver, db))
    except Exception as e:
        print("  skip %s: %s" % (db, e))
PYSQL
}

# ---------------------------------------------------------------- 换二进制（保留数据）
do_keep_data() {
    backup_installed
    log "停止 1panel-core / 1panel-agent"
    systemctl stop 1panel-core 1panel-agent 2>/dev/null || true
    install -m 755 "$SRC/1panel-core"  "$CORE_BIN"
    install -m 755 "$SRC/1panel-agent" "$AGENT_BIN"
    # lang / GeoIP 与官方升级流程保持一致；1pctl 不替换（换了要重做 BASE_DIR/LANGUAGE 的 sed）
    if [[ -d "$SRC/lang" ]]; then
        mkdir -p /usr/local/bin/lang
        cp -a "$SRC/lang/." /usr/local/bin/lang/
    fi
    if [[ -f "$SRC/GeoIP.mmdb" && -d "$BASE_DIR/1panel/geo" ]]; then
        cp -a "$SRC/GeoIP.mmdb" "$BASE_DIR/1panel/geo/GeoIP.mmdb"
    fi
    # 顺序很重要：1pctl 的 ORIGINAL_VERSION 与 DB 的 SystemVersion 都要在**启动之前**改好，
    # 否则 core 启动时 hook.Init() 会用 ORIGINAL_VERSION 覆盖 settings.SystemVersion。
    set_ctl_version "$VERSION"
    set_system_version "$VERSION"

    log "启动服务（新 core 会自行完成数据库迁移）"
    systemctl start 1panel-agent 2>/dev/null || true
    sleep 3
    systemctl start 1panel-core 2>/dev/null || true
    sleep 5
    systemctl is-active 1panel-agent >/dev/null || warn "1panel-agent 未运行，请查 journalctl -u 1panel-agent"
    systemctl is-active 1panel-core  >/dev/null || warn "1panel-core 未运行，请查 journalctl -u 1panel-core"

    # 启动后复核：迁移或缓存回写可能改掉版本号，发现不一致再改一次并重启 core
    local cur=""
    cur="$(1pctl version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
    if [[ -n "$cur" && "$cur" != "$VERSION" ]]; then
        warn "启动后版本号为 ${cur}（期望 ${VERSION}）：多为 1pctl 的 ORIGINAL_VERSION 陈旧，二次校正"
        set_ctl_version "$VERSION"
        set_system_version "$VERSION"
        systemctl restart 1panel-core 2>/dev/null || true
        sleep 5
    fi
}

# ---------------------------------------------------------------- 卸载后重装
do_fresh() {
    [[ -x "$PCTL_BIN" ]] || { PLAN="install"; do_install; return; }
    backup_installed
    local keep_answer="n"   # 卸载脚本的提问是「是否删除数据」：[Yy] 删，[Nn] 保留
    local data_policy="保留"
    if [[ $WIPE_DATA -eq 1 ]]; then data_policy="删除"; keep_answer="y"; fi
    log "执行 1pctl uninstall（/opt/1panel 数据：${data_policy}）"
    printf 'y\n%s\n' "$keep_answer" | "$PCTL_BIN" uninstall || die "卸载失败，请手工执行 1pctl uninstall"
    INSTALLED=0
    do_install
}

case "$PLAN" in
    install)   do_install ;;
    keep-data) do_keep_data ;;
    fresh)     do_fresh ;;
esac

# ---------------------------------------------------------------- 收尾校验
log "校验："
if [[ -x "$PCTL_BIN" ]]; then
    "$PCTL_BIN" version 2>/dev/null || warn "1pctl version 读取失败"
fi
if command -v curl >/dev/null 2>&1; then
    port=""
    if [[ -x "$PCTL_BIN" ]]; then
        port="$("$PCTL_BIN" user-info 2>/dev/null | grep -oE ':[0-9]{2,5}/' | head -1 | tr -d ':/' || true)"
    fi
    if [[ -z "$port" ]]; then port="10086"; fi
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "http://127.0.0.1:${port}/" || true)"
    log "面板 HTTP 探测（端口 ${port}）：${code:-无响应}"
fi
cat <<EOF

完成。官方版本：${VERSION}（${MODE} 通道 / ${EDITION}）
下一步打 Mod（版本守卫会核对 SUPPORTED.json）：

  curl -fsSL https://raw.githubusercontent.com/${REPO}/main/quick_start.sh | sudo bash

EOF
if [[ -n "${BACKUP_DIR:-}" ]]; then log "回滚备份：${BACKUP_DIR}"; fi
