package v2

// 面板内「Mod 一键更新」（补丁文件，新增；支持同基线升级与跨官方版本一键升级）
//
// 为什么不在本进程里直接跑 install.sh：
//   install.sh 第一件事是 `systemctl stop 1panel-core 1panel-agent`。它若作为
//   agent 的子进程运行，就处在 1panel-agent.service 的 cgroup 里，systemctl stop
//   会把这个 cgroup 全部杀掉——包括正在跑 install.sh 的进程，升级会半途而废。
//   所以这里把动作写成一个 runner 脚本，用 `systemd-run --unit=1panel-mod-upgrade --collect`
//   起独立临时单元执行，它的生命周期与 1panel-agent 无关。
//
// 跨官方版本升级（如 2.6.0-mod.1 → 2.6.1-mod.1）的精简做法（方案 1）：
//   - 不下载官方 75MB 安装包，只下载目标 Mod 产物（其 core 就是目标官方版源码 + 我们的补丁，
//     数据库迁移由它启动时自己跑）；
//   - 先整组备份（core/agent/1pctl/core.db/agent.db/VERSION），失败整组还原；
//   - 停服务后改「版本号的两个来源」：/usr/local/bin/1pctl 的 ORIGINAL_VERSION、
//     core.db/agent.db 的 settings.SystemVersion（见 AGENTS 硬坑 #17）；
//   - 再交产物内 install.sh 做：备份→换二进制→写 MOD_VERSION→启动→菜单注入→日志默认值→探测；
//   - lang/ 与 GeoIP.mmdb 不刷新，弹窗提示可用 SSH 两步命令（install_official --keep-data）补齐。
//
// 接口：
//   POST /api/v2/waf-log/mod/upgrade        {tag?}
//   GET  /api/v2/waf-log/mod/upgrade/status → {running, finished, rc, ok, current, log, target_*}
//
// 安全边界：只允许目标官方基线 >= 本机（不允许降级）；没有定时轮询，只有用户点「一键更新」才动。

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	wafModRoot        = "/opt/1panel-mod"
	wafModReleasesDir = "/opt/1panel-mod/releases"
	wafModUpgradeLog  = "/opt/1panel-mod/upgrade.log"
	wafModUpgradeRC   = "/opt/1panel-mod/upgrade.rc"
	wafModUpgradeUnit = "1panel-mod-upgrade"
	wafModUpgradeDir  = "/opt/1panel-mod/upgrade"
	wafModUpgradeSh   = "/opt/1panel-mod/upgrade/run.sh"
	wafModUpgradeMeta = "/opt/1panel-mod/upgrade/target"
	wafModCurrentFile = "/opt/1panel/1panel-mod/VERSION"
	wafModAnsiRE      = `\x1b\[[0-9;]*[a-zA-Z]`
)

var wafModMirrors = []string{
	"https://gh-proxy.org/",
	"https://gh-proxy.com/",
	"https://ghfast.top/",
	"https://ghproxy.net/",
}

type wafModUpgradeReq struct {
	Tag string `json:"tag"`
}

// wafModRunner 是独立 systemd 单元里执行的更新脚本（由 Go 填占位符后写到磁盘）
const wafModRunner = `#!/usr/bin/env bash
# 1Panel Mod 更新执行器（由 1panel-agent 生成；在 systemd-run 独立单元里跑）
set -u
LOG='@@LOG@@'
RC='@@RC@@'
REL_DIR='@@REL_DIR@@'
TARGET_TAG='@@TARGET_TAG@@'
TARGET_UPSTREAM='@@TARGET_UPSTREAM@@'
CUR_UPSTREAM='@@CUR_UPSTREAM@@'
PCTL=/usr/local/bin/1pctl
MOD_VERSION_FILE=/opt/1panel/1panel-mod/VERSION
STAMP=$(date +%Y%m%d-%H%M%S)
BKD="/opt/1panel-waf-backup/upgrade-${STAMP}"

exec >>"$LOG" 2>&1
echo "== [runner] $(date '+%F %T') target=${TARGET_TAG} upstream=${TARGET_UPSTREAM} current=${CUR_UPSTREAM}"

BASE_DIR=/opt
if [ -f "$PCTL" ]; then
  b=$(grep -m1 '^BASE_DIR=' "$PCTL" | sed 's/^BASE_DIR=//;s/["'\'']//g')
  [ -n "$b" ] && BASE_DIR="$b"
fi

backup() {
  mkdir -p "$BKD"
  [ -f /usr/local/bin/1panel-core ] && cp -a /usr/local/bin/1panel-core "$BKD/1panel-core"
  [ -f /usr/local/bin/1panel-agent ] && cp -a /usr/local/bin/1panel-agent "$BKD/1panel-agent"
  [ -f "$PCTL" ] && cp -a "$PCTL" "$BKD/1pctl"
  [ -f "$BASE_DIR/1panel/db/core.db" ] && cp -a "$BASE_DIR/1panel/db/core.db" "$BKD/core.db"
  [ -f "$BASE_DIR/1panel/db/agent.db" ] && cp -a "$BASE_DIR/1panel/db/agent.db" "$BKD/agent.db"
  if [ -f "$MOD_VERSION_FILE" ]; then
    cp -a "$MOD_VERSION_FILE" "$BKD/mod_version"
  else
    : > "$BKD/no_mod_version"
  fi
}

restore() {
  echo "== [runner] 回滚到 ${BKD}"
  systemctl stop 1panel-core 1panel-agent >/dev/null 2>&1
  if [ -f "$BKD/1panel-core" ]; then install -m 755 "$BKD/1panel-core" /usr/local/bin/1panel-core; fi
  if [ -f "$BKD/1panel-agent" ]; then install -m 755 "$BKD/1panel-agent" /usr/local/bin/1panel-agent; fi
  if [ -f "$BKD/1pctl" ]; then cp -a "$BKD/1pctl" "$PCTL"; chmod 755 "$PCTL"; fi
  if [ -f "$BKD/core.db" ]; then cp -a "$BKD/core.db" "$BASE_DIR/1panel/db/core.db"; fi
  if [ -f "$BKD/agent.db" ]; then cp -a "$BKD/agent.db" "$BASE_DIR/1panel/db/agent.db"; fi
  if [ -f "$BKD/mod_version" ]; then
    mkdir -p /opt/1panel/1panel-mod
    cp -a "$BKD/mod_version" "$MOD_VERSION_FILE"
  elif [ -f "$BKD/no_mod_version" ]; then
    rm -f "$MOD_VERSION_FILE"
  fi
  systemctl start 1panel-agent >/dev/null 2>&1
  sleep 3
  systemctl start 1panel-core >/dev/null 2>&1
  sleep 3
}

fail() {
  echo "== [runner] 失败: $1"
  restore
  echo 1 > "$RC"
  exit 1
}

backup
if [ ! -f "$BKD/1panel-core" ] || [ ! -f "$BKD/core.db" ]; then
  echo "== [runner] 备份不完整，未做任何改动就中止（${BKD}）"
  echo 1 > "$RC"
  exit 1
fi
echo "== [runner] 已备份到 ${BKD}"

if [ "$TARGET_UPSTREAM" != "$CUR_UPSTREAM" ]; then
  echo "== [runner] 跨官方版本：${CUR_UPSTREAM} -> ${TARGET_UPSTREAM}"
  systemctl stop 1panel-core 1panel-agent >/dev/null 2>&1
  if [ ! -f "$PCTL" ] || ! grep -q '^ORIGINAL_VERSION=' "$PCTL"; then
    fail "1pctl 缺少 ORIGINAL_VERSION"
  fi
  sed -i "s/^ORIGINAL_VERSION=.*/ORIGINAL_VERSION=${TARGET_UPSTREAM}/" "$PCTL" || fail "改 1pctl ORIGINAL_VERSION 失败"
  echo "  1pctl ORIGINAL_VERSION -> ${TARGET_UPSTREAM}"
  if ! command -v python3 >/dev/null 2>&1; then
    fail "缺少 python3，无法同步 SystemVersion"
  fi
  python3 - "$BASE_DIR" "$TARGET_UPSTREAM" <<'PYSQL' || fail "同步 SystemVersion 失败"
import os, sqlite3, sys
base, ver = sys.argv[1], sys.argv[2]
for db in (os.path.join(base, "1panel/db/core.db"), os.path.join(base, "1panel/db/agent.db")):
    if not os.path.isfile(db):
        continue
    con = sqlite3.connect(db)
    con.execute("update settings set value=? where key='SystemVersion'", (ver,))
    con.commit(); con.close()
    print("  SystemVersion -> %s (%s)" % (ver, db))
PYSQL
fi

echo "== [runner] 执行 ${REL_DIR}/install.sh"
bash "${REL_DIR}/install.sh"
rc=$?
if [ "$rc" -ne 0 ]; then
  fail "install.sh 退出码 ${rc}"
fi

CUR_NOW=$(/usr/local/bin/1pctl version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1)
MOD_NOW=$(cat "$MOD_VERSION_FILE" 2>/dev/null | tr -d '[:space:]')
echo "== [runner] 校验：1pctl=${CUR_NOW} mod=${MOD_NOW}（期望 1pctl=${TARGET_UPSTREAM} mod=${TARGET_TAG}）"
if [ "$CUR_NOW" != "$TARGET_UPSTREAM" ] || [ "$MOD_NOW" != "$TARGET_TAG" ]; then
  fail "升级后校验不一致"
fi
echo "== [runner] 完成 $(date '+%F %T')"
echo 0 > "$RC"
`

func wafModReadCurrent() string {
	if raw, err := os.ReadFile(wafModCurrentFile); err == nil {
		if v := strings.TrimSpace(string(raw)); v != "" {
			return v
		}
	}
	return "unknown"
}

func wafModUpgradeRunning() bool {
	if _, err := os.Stat(wafModUpgradeRC); err == nil {
		return false
	}
	out, _ := exec.Command("systemctl", "is-active", wafModUpgradeUnit).CombinedOutput()
	state := strings.TrimSpace(string(out))
	return state == "active" || state == "activating" || state == "reloading"
}

// wafModGetRelease 按 tag 取 Release 详情
func wafModGetRelease(cli *http.Client, tag string) (*wafModRelease, error) {
	req, err := http.NewRequest("GET", "https://api.github.com/repos/"+wafModRepo+"/releases/tags/"+tag, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "1panel-waf-patch/1.0")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("查询 Release 失败：%v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == 404 {
		return nil, fmt.Errorf("Release %s 不存在（可能尚未发布）", tag)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub API 返回 HTTP %d", resp.StatusCode)
	}
	var rel wafModRelease
	if err := json.Unmarshal(raw, &rel); err != nil {
		return nil, fmt.Errorf("解析 Release 失败：%v", err)
	}
	return &rel, nil
}

// wafModFetch 按候选顺序下载到 dst，任一成功即返回实际使用的 URL
func wafModFetch(cands []string, dst string) (string, error) {
	var lastErr error
	for _, u := range cands {
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "1panel-waf-patch/1.0")
		cli := &http.Client{Timeout: 10 * time.Minute}
		resp, err := cli.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("%s 连接失败", u)
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			lastErr = fmt.Errorf("%s 返回 HTTP %d", u, resp.StatusCode)
			continue
		}
		out, err := os.Create(dst)
		if err != nil {
			resp.Body.Close()
			return "", err
		}
		_, cpErr := io.Copy(out, resp.Body)
		out.Close()
		resp.Body.Close()
		if cpErr != nil {
			lastErr = fmt.Errorf("%s 下载中断", u)
			continue
		}
		return u, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("下载失败：GitHub 直连与加速镜像都不可用")
	}
	return "", lastErr
}

func wafModFileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// wafModExtractTarGz 解压并剥掉第一层目录，防目录穿越
func wafModExtractTarGz(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.ToSlash(h.Name)
		i := strings.IndexByte(name, '/')
		if i < 0 {
			continue
		}
		rel := name[i+1:]
		if rel == "" || strings.HasPrefix(rel, "..") || strings.Contains(rel, "../") {
			continue
		}
		target := filepath.Join(dst, rel)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(h.Mode) & 0o777
			if mode == 0 {
				mode = 0o644
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			_, cpErr := io.Copy(out, tr)
			out.Close()
			if cpErr != nil {
				return cpErr
			}
		}
	}
	return nil
}

func wafModMirrorURLs(url string) []string {
	var res []string
	for _, m := range wafModMirrors {
		res = append(res, m+url)
	}
	return res
}

// WafModUpgrade POST /api/v2/waf-log/mod/upgrade
func (b *BaseApi) WafModUpgrade(c *gin.Context) {
	var req wafModUpgradeReq
	_ = c.ShouldBindJSON(&req)
	out := gin.H{"started": false}

	current := wafModReadCurrent()
	upstream := wafModUpstreamVersion()
	if upstream == "" {
		out["error"] = "读不到本机 1Panel 版本（1pctl version），无法匹配 Mod 产物"
		wafOK(c, out)
		return
	}
	if wafModUpgradeRunning() {
		out["error"] = "已有 Mod 更新任务在运行，请稍候"
		wafOK(c, out)
		return
	}

	cli := &http.Client{Timeout: 20 * time.Second}
	tag := req.Tag
	if tag == "" {
		tag, _ = wafModPickTarget(cli, upstream)
	}
	if tag == "" {
		out["error"] = fmt.Sprintf("没有找到适用于 1Panel %s（或更高）的 Mod 版本", upstream)
		wafOK(c, out)
		return
	}
	if tag == current {
		out["error"] = "当前已是最新版本（" + current + "）"
		wafOK(c, out)
		return
	}
	tagUpstream := wafModTagUpstream(tag)
	if tagUpstream == "" {
		out["error"] = "无法识别的 Mod tag：" + tag
		wafOK(c, out)
		return
	}
	cmp := wafModVerCmp(tagUpstream, upstream)
	if cmp < 0 {
		out["error"] = fmt.Sprintf("目标 %s 的官方基线 %s 低于本机 1Panel %s，不支持降级", tag, tagUpstream, upstream)
		wafOK(c, out)
		return
	}
	cross := cmp > 0

	rel, err := wafModGetRelease(cli, tag)
	if err != nil {
		out["error"] = err.Error()
		wafOK(c, out)
		return
	}
	arch := runtime.GOARCH
	assetName := fmt.Sprintf("1panel-waf-%s-linux-%s.tar.gz", tagUpstream, arch)
	sumsName := fmt.Sprintf("1panel-waf-%s-linux-%s.SHA256SUMS", tagUpstream, arch)
	var assetURL, sumsURL string
	for _, a := range rel.Assets {
		if a.Name == assetName {
			assetURL = a.BrowserDownloadURL
		}
		if a.Name == sumsName {
			sumsURL = a.BrowserDownloadURL
		}
	}
	if assetURL == "" || sumsURL == "" {
		out["error"] = fmt.Sprintf("Release %s 里没有 %s 或 %s 资产", tag, assetName, sumsName)
		wafOK(c, out)
		return
	}

	tmpDir := filepath.Join(wafModRoot, "tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		out["error"] = "创建临时目录失败：" + err.Error()
		wafOK(c, out)
		return
	}
	tgzPath := filepath.Join(tmpDir, assetName)
	sumsPath := filepath.Join(tmpDir, sumsName)

	// 1) 先取 SHA256SUMS（直连 + 镜像）
	if _, err := wafModFetch(append([]string{sumsURL}, wafModMirrorURLs(sumsURL)...), sumsPath); err != nil {
		out["error"] = "下载校验文件失败：" + err.Error()
		wafOK(c, out)
		return
	}
	sumsRaw, _ := os.ReadFile(sumsPath)
	expected := ""
	for _, line := range strings.Split(string(sumsRaw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == assetName {
			expected = strings.ToLower(fields[0])
			break
		}
	}
	if expected == "" {
		out["error"] = "校验文件里没有 " + assetName + " 的哈希"
		wafOK(c, out)
		return
	}

	// 2) 下载产物（GitHub 直连优先，失败换镜像）
	usedURL, err := wafModFetch(append([]string{assetURL}, wafModMirrorURLs(assetURL)...), tgzPath)
	if err != nil {
		out["error"] = "下载产物失败：" + err.Error()
		wafOK(c, out)
		return
	}
	actual, err := wafModFileSHA256(tgzPath)
	if err != nil || actual != expected {
		_ = os.Remove(tgzPath)
		out["error"] = "SHA256 校验失败，已中止升级"
		wafOK(c, out)
		return
	}

	// 3) 解压到与 quick_start.sh 相同的布局
	relDir := filepath.Join(wafModReleasesDir, tag+"-"+arch)
	_ = os.RemoveAll(relDir)
	if err := wafModExtractTarGz(tgzPath, relDir); err != nil {
		_ = os.RemoveAll(relDir)
		out["error"] = "解压失败：" + err.Error()
		wafOK(c, out)
		return
	}
	_ = os.Remove(tgzPath)
	for _, f := range []string{"install.sh", "1panel-core", "1panel-agent"} {
		if _, err := os.Stat(filepath.Join(relDir, f)); err != nil {
			_ = os.RemoveAll(relDir)
			out["error"] = "产物缺少 " + f + "，已中止"
			wafOK(c, out)
			return
		}
	}

	// 4) 写 runner 脚本 + 状态标记，交独立临时单元执行
	if err := os.MkdirAll(wafModUpgradeDir, 0o755); err != nil {
		out["error"] = "创建升级目录失败：" + err.Error()
		wafOK(c, out)
		return
	}
	script := wafModRunner
	repl := map[string]string{
		"@@LOG@@":             wafModUpgradeLog,
		"@@RC@@":              wafModUpgradeRC,
		"@@REL_DIR@@":         relDir,
		"@@TARGET_TAG@@":      tag,
		"@@TARGET_UPSTREAM@@": tagUpstream,
		"@@CUR_UPSTREAM@@":    upstream,
	}
	for k, v := range repl {
		script = strings.ReplaceAll(script, k, v)
	}
	if err := os.WriteFile(wafModUpgradeSh, []byte(script), 0o755); err != nil {
		out["error"] = "写 runner 脚本失败：" + err.Error()
		wafOK(c, out)
		return
	}
	mode := "same"
	if cross {
		mode = "cross"
	}
	_ = os.WriteFile(wafModUpgradeMeta, []byte(fmt.Sprintf("%s %s %s\n", tag, tagUpstream, mode)), 0o644)

	_ = os.Remove(wafModUpgradeLog)
	_ = os.Remove(wafModUpgradeRC)
	runOut, runErr := exec.Command(
		"systemd-run", "--unit="+wafModUpgradeUnit, "--collect",
		"--property=Type=exec",
		"--description=1panel-mod upgrade to "+tag,
		"/bin/bash", wafModUpgradeSh,
	).CombinedOutput()
	if runErr != nil {
		_ = os.RemoveAll(relDir)
		out["error"] = "启动升级任务失败（需要 systemd-run）：" + strings.TrimSpace(string(runOut)) + " " + runErr.Error()
		wafOK(c, out)
		return
	}

	out["started"] = true
	out["tag"] = tag
	out["from"] = current
	out["cross"] = cross
	out["from_upstream"] = upstream
	out["to_upstream"] = tagUpstream
	out["via"] = usedURL
	wafOK(c, out)
}

// WafModUpgradeStatus GET /api/v2/waf-log/mod/upgrade/status
func (b *BaseApi) WafModUpgradeStatus(c *gin.Context) {
	out := gin.H{
		"current":  wafModReadCurrent(),
		"running":  false,
		"finished": false,
		"rc":       -1,
		"log":      "",
	}
	if raw, err := os.ReadFile(wafModUpgradeRC); err == nil {
		out["finished"] = true
		n, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
		out["rc"] = n
		out["ok"] = n == 0
	} else if wafModUpgradeRunning() {
		out["running"] = true
	}
	if raw, err := os.ReadFile(wafModUpgradeMeta); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 2 {
			out["target_tag"] = fields[0]
			out["target_upstream"] = fields[1]
			if len(fields) >= 3 {
				out["cross"] = fields[2] == "cross"
			}
		}
	}
	if f, err := os.Open(wafModUpgradeLog); err == nil {
		defer f.Close()
		if st, err := f.Stat(); err == nil {
			off := st.Size() - 4096
			if off < 0 {
				off = 0
			}
			_, _ = f.Seek(off, io.SeekStart)
			buf, _ := io.ReadAll(f)
			txt := string(buf)
			if re, err := regexp.Compile(wafModAnsiRE); err == nil {
				txt = re.ReplaceAllString(txt, "")
			}
			out["log"] = txt
		}
	}
	wafOK(c, out)
}
