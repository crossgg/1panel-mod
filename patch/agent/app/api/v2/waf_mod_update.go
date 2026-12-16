package v2

// 面板「Mod 版更新检测」（补丁文件，新增）
//
// 与官方社区版更新完全并列、互不干扰：
//   - 官方：GET /core/settings/upgrade → OSS 取 stable/latest，POST 会替换二进制（会覆盖补丁）
//   - Mod ：GET /waf-log/mod/version?check=1 → 按 SUPPORTED.json 里「已发布且官方基线最高」的
//           Mod tag 查 Release；索引不可用时回退 /releases/latest。
//           目标官方基线高于本机时标记 cross_upstream=true（面板内一键跨版本升级会同时升官方版本号）。
//
// 关键约束（按用户需求）：
//   - **只在用户点击「检查 Mod 更新」时**才发网络请求；页面加载/不带 check 参数只读本地版本
//   - 本接口只负责「检查」，不执行任何写操作；面板内一键升级见 waf_mod_upgrade.go
//   - 仓库尚未创建/未公开/网络不通时返回友好文案，不报 500
//   - 没有任何定时轮询

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	wafModRepo        = "crossgg/1panel-mod"
	wafModVersionFile = "/opt/1panel/1panel-mod/VERSION"
	wafModIndexURL    = "https://raw.githubusercontent.com/crossgg/1panel-mod/main/SUPPORTED.json"
)

type wafModAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

type wafModRelease struct {
	TagName     string        `json:"tag_name"`
	Name        string        `json:"name"`
	Body        string        `json:"body"`
	PublishedAt string        `json:"published_at"`
	HTMLURL     string        `json:"html_url"`
	Assets      []wafModAsset `json:"assets"`
}

type wafModIndexEntry struct {
	Mod      string   `json:"mod"`
	Upstream []string `json:"upstream"`
	Status   string   `json:"status"`
}

type wafModIndex struct {
	Releases []wafModIndexEntry `json:"releases"`
}

// wafModUpstreamVersion 从 1pctl version 读本机官方版本（如 v2.6.0）
func wafModUpstreamVersion() string {
	bin := "/usr/local/bin/1pctl"
	if _, err := os.Stat(bin); err != nil {
		bin = "1pctl"
	}
	out, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil && string(out) == "" {
		return ""
	}
	return regexp.MustCompile(`v\d+\.\d+\.\d+`).FindString(string(out))
}

// wafModSeq 取 v2.6.0-mod.12 里的 12，用于自然排序（避免字典序把 .10 排在 .9 前面）
func wafModSeq(tag string) int {
	i := strings.LastIndex(tag, "-mod.")
	if i < 0 {
		return 0
	}
	n, _ := strconv.Atoi(tag[i+len("-mod."):])
	return n
}

// wafModTagUpstream 从 Mod tag（v2.6.1-mod.2）取官方基线版本 v2.6.1
func wafModTagUpstream(tag string) string {
	if i := strings.Index(tag, "-mod."); i > 0 {
		return tag[:i]
	}
	return ""
}

// wafModVerCmp 比较 v2.6.1 这类 x.y.z 版本号：a>b 返回 1，a<b 返回 -1，相等 0
func wafModVerCmp(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "v"), ".")
	pb := strings.Split(strings.TrimPrefix(b, "v"), ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			vb, _ = strconv.Atoi(pb[i])
		}
		if va > vb {
			return 1
		}
		if va < vb {
			return -1
		}
	}
	return 0
}

// wafModPickTarget 从 SUPPORTED.json 里选「已发布、官方基线最高」的 Mod 版本。
// 返回 (modTag, upstreamVersion)；索引不可用 / 没有 published 条目 / 最高基线比本机还旧时返回空。
// 同基线内多个 Mod 版本时取序号最大的。
func wafModPickTarget(cli *http.Client, localUpstream string) (string, string) {
	if localUpstream == "" {
		return "", ""
	}
	req, err := http.NewRequest("GET", wafModIndexURL, nil)
	if err != nil {
		return "", ""
	}
	req.Header.Set("User-Agent", "1panel-waf-patch/1.0")
	resp, err := cli.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", ""
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var idx wafModIndex
	if json.Unmarshal(raw, &idx) != nil {
		return "", ""
	}
	bestTag, bestUp := "", ""
	for _, r := range idx.Releases {
		if r.Status != "" && r.Status != "published" {
			continue
		}
		for _, v := range r.Upstream {
			if bestTag == "" || wafModVerCmp(v, bestUp) > 0 ||
				(wafModVerCmp(v, bestUp) == 0 &&
					(wafModSeq(r.Mod) > wafModSeq(bestTag) ||
						(wafModSeq(r.Mod) == wafModSeq(bestTag) && r.Mod > bestTag))) {
				bestTag, bestUp = r.Mod, v
			}
		}
	}
	if bestTag == "" {
		return "", ""
	}
	// 官方基线比本机旧：不支持降级，交给 releases/latest 回退
	if wafModVerCmp(bestUp, localUpstream) < 0 {
		return "", ""
	}
	return bestTag, bestUp
}

// wafModCrossTip 跨版本升级提示：说明会顺带把官方版本号抬上去，以及 lang/GeoIP 的补齐方式
func wafModCrossTip(from, to string) string {
	base := "https://raw.githubusercontent.com/" + wafModRepo + "/main"
	return fmt.Sprintf(
		"跨版本升级：点击一键更新会同时把 1Panel 从 %s 升到 %s（数据保留，自动备份并执行数据库迁移）。"+
			"本方式不刷新 CLI 语言包与 GeoIP 库；如需一并补齐，请改用仓库的 SSH 两步升级命令：\n"+
			"curl -fsSL %s/install_official.sh | sudo bash -s -- --auto --keep-data\n"+
			"curl -fsSL %s/quick_start.sh | sudo bash",
		from, to, base, base)
}

// WafModVersion GET /api/v2/waf-log/mod/version?check=1
func (b *BaseApi) WafModVersion(c *gin.Context) {
	current := "unknown"
	if raw, err := os.ReadFile(wafModVersionFile); err == nil {
		if v := strings.TrimSpace(string(raw)); v != "" {
			current = v
		}
	}
	out := gin.H{
		"repo":           wafModRepo,
		"repo_url":       "https://github.com/" + wafModRepo,
		"releases_url":   "https://github.com/" + wafModRepo + "/releases",
		"current":        current,
		"checked":        false,
		"has_update":     false,
		"cross_upstream": false,
	}

	if c.Query("check") != "1" {
		wafOK(c, out)
		return
	}
	out["checked"] = true

	upstream := wafModUpstreamVersion()
	out["upstream"] = upstream

	cli := &http.Client{Timeout: 10 * time.Second}
	apiPath := "releases/latest"
	if tag, up := wafModPickTarget(cli, upstream); tag != "" {
		apiPath = "releases/tags/" + tag
		out["selected_tag"] = tag
		out["latest_upstream"] = up
		out["cross_upstream"] = wafModVerCmp(up, upstream) > 0
	}

	req, err := http.NewRequest("GET", "https://api.github.com/repos/"+wafModRepo+"/"+apiPath, nil)
	if err != nil {
		out["error"] = err.Error()
		wafOK(c, out)
		return
	}
	req.Header.Set("User-Agent", "1panel-waf-patch/1.0")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := cli.Do(req)
	if err != nil {
		out["error"] = "检查失败：" + err.Error()
		wafOK(c, out)
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == 404 {
		if upstream != "" && apiPath != "releases/latest" {
			out["error"] = fmt.Sprintf("本机 1Panel %s 对应的 Mod 版本尚未发布 Release（%s）", upstream, wafModRepo)
		} else {
			out["error"] = "仓库尚未创建、未公开，或还没有发布过 Release（" + wafModRepo + "）"
		}
		wafOK(c, out)
		return
	}
	if resp.StatusCode != 200 {
		out["error"] = fmt.Sprintf("GitHub API 返回 HTTP %d", resp.StatusCode)
		wafOK(c, out)
		return
	}
	var rel wafModRelease
	if err := json.Unmarshal(raw, &rel); err != nil {
		out["error"] = "解析 Release 信息失败：" + err.Error()
		wafOK(c, out)
		return
	}
	out["latest"] = rel.TagName
	out["name"] = rel.Name
	out["published_at"] = rel.PublishedAt
	out["html_url"] = rel.HTMLURL
	out["notes"] = rel.Body
	out["assets"] = rel.Assets
	hasUpdate := rel.TagName != "" && rel.TagName != current
	out["has_update"] = hasUpdate

	// 回退 releases/latest 时 SUPPORTED.json 没给 latest_upstream，从 tag 名反推
	if _, ok := out["latest_upstream"]; !ok {
		if up := wafModTagUpstream(rel.TagName); up != "" {
			out["latest_upstream"] = up
			out["cross_upstream"] = upstream != "" && wafModVerCmp(up, upstream) > 0
		}
	}
	if cross, _ := out["cross_upstream"].(bool); cross && hasUpdate && upstream != "" {
		target, _ := out["latest_upstream"].(string)
		out["cross_tip"] = wafModCrossTip(upstream, target)
	}
	wafOK(c, out)
}
