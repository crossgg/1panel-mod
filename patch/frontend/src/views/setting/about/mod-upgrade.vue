<template>
    <div class="mod-upgrade-root">
        <el-link underline="never" type="primary" class="mod-link" @click="open">Mod 更新</el-link>
        <el-dialog v-model="visible" title="Mod 版更新" width="620px" :close-on-click-modal="false" @closed="onClosed">
            <div class="mod-row">
                <span class="mod-label">当前版本</span>
                <b>{{ info.current || '未安装' }}</b>
                <span class="mod-sub">{{ info.repo }}</span>
            </div>

            <el-button type="primary" plain size="small" :loading="checking" :disabled="phase === 'running'" @click="check">
                检查更新
            </el-button>

            <template v-if="info.checked">
                <el-alert v-if="info.error" type="warning" :closable="false" show-icon :title="info.error" class="mod-gap" />
                <template v-else>
                    <div class="mod-row mod-gap">
                        <span class="mod-label">最新版本</span>
                        <b>{{ info.latest || '-' }}</b>
                        <el-tag v-if="info.has_update" type="warning" size="small">{{ isCross ? '跨版本更新' : '有新版本' }}</el-tag>
                        <el-tag v-else type="success" size="small">已是最新</el-tag>
                    </div>
                    <div class="mod-sub" v-if="info.published_at">发布时间：{{ info.published_at }}</div>
                    <div class="mod-notes" v-if="info.notes">{{ info.notes }}</div>
                </template>
            </template>

            <!-- 可一键更新 -->
            <template v-if="canUpgrade && phase === ''">
                <div class="mod-actions mod-gap">
                    <el-button type="primary" @click="phase = 'confirm'">
                        {{ isCross ? '跨版本更新到 ' + info.latest : '一键更新到 ' + info.latest }}
                    </el-button>
                    <span class="mod-sub">面板内完成：下载校验 → 备份 → 换二进制 → 重启，约 30~60 秒</span>
                </div>
                <el-alert v-if="isCross" type="warning" :closable="false" show-icon class="mod-gap">
                    <template #title>
                        <div class="mod-cross-tip">{{ info.cross_tip || ('跨版本升级：将同时把 1Panel 从 ' + info.upstream + ' 升到 ' + info.latest_upstream + '（数据保留，自动备份并执行数据库迁移）') }}</div>
                    </template>
                </el-alert>
                <el-alert v-else type="info" :closable="false" show-icon class="mod-gap">
                    <template #title>
                        只升级 Mod 补丁本身（不改变官方 1Panel 版本）。仓库发布更高官方基线的 Mod 版本后，这里会自动出现「跨版本更新」。
                    </template>
                </el-alert>
            </template>

            <div v-if="phase === 'confirm'" class="mod-gap">
                <el-alert
                    v-if="isCross"
                    type="warning"
                    :closable="false"
                    show-icon
                    :title="'跨版本更新：将同时把 1Panel 从 ' + info.upstream + ' 升到 ' + info.latest_upstream + '，会执行数据库迁移（已自动备份）。更新期间 1panel-core / 1panel-agent 会重启（面板短暂打不开，约 30~60 秒）；OpenResty 与网站不受影响。继续吗？'"
                />
                <el-alert
                    v-else
                    type="warning"
                    :closable="false"
                    show-icon
                    title="更新期间 1panel-core / 1panel-agent 会重启（面板短暂打不开，约 30~60 秒）；OpenResty 与网站不受影响。继续吗？"
                />
                <div class="mod-actions mod-gap">
                    <el-button size="small" @click="phase = ''">取消</el-button>
                    <el-button type="primary" size="small" :loading="starting" @click="startUpgrade">确认更新</el-button>
                </div>
            </div>

            <template v-if="phase === 'running' || phase === 'done'">
                <el-alert
                    v-if="phase === 'running'"
                    type="info"
                    :closable="false"
                    show-icon
                    class="mod-gap"
                    title="正在更新：面板会短暂重启，请勿关闭页面…"
                />
                <el-alert
                    v-else-if="doneOk"
                    type="success"
                    :closable="false"
                    show-icon
                    class="mod-gap"
                    :title="'已更新到 ' + (status.current || info.latest)"
                />
                <el-alert
                    v-else
                    type="error"
                    :closable="false"
                    show-icon
                    class="mod-gap"
                    title="更新失败：已自动回滚到更新前状态。下方是更新日志末尾，也可在 SSH 里重跑 quick_start.sh"
                />
                <div v-if="phase === 'done' && doneOk" class="mod-actions mod-gap">
                    <el-button type="primary" size="small" @click="reloadPage">刷新页面</el-button>
                </div>
                <pre v-if="status.log" class="mod-log">{{ status.log }}</pre>
            </template>

            <div class="mod-gap">
                <el-link type="primary" :href="info.releases_url" target="_blank" rel="noopener noreferrer">
                    前往 {{ info.repo }} Releases
                </el-link>
            </div>
            <template #footer>
                <el-button @click="visible = false">关闭</el-button>
            </template>
        </el-dialog>
    </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue';
import { getWafModVersion, getWafModUpgradeStatus, postWafModUpgrade } from '@/api/modules/waf-log';

const visible = ref(false);
const checking = ref(false);
const starting = ref(false);
const phase = ref<'' | 'confirm' | 'running' | 'done'>('');
const doneOk = ref(false);
const status = ref<any>({});
let timer: any = null;

const info = ref<any>({
    repo: 'crossgg/1panel-mod',
    releases_url: 'https://github.com/crossgg/1panel-mod/releases',
    current: '',
    checked: false,
    has_update: false,
    cross_upstream: false,
});

const unwrap = (res: any) => (res && res.data !== undefined ? res.data : res || {});

const canUpgrade = computed(() => !!(info.value.has_update && info.value.latest && !info.value.error));
// 目标 Mod 的官方基线高于本机：一键更新会顺带把官方版本号抬上去（跨版本）
const isCross = computed(() => !!(info.value.has_update && info.value.cross_upstream));

const stopPoll = () => {
    if (timer) {
        clearInterval(timer);
        timer = null;
    }
};

// 打开弹窗时只读本地版本，不发网络请求
const open = async () => {
    visible.value = true;
    phase.value = '';
    status.value = {};
    try {
        info.value = { ...info.value, ...unwrap(await getWafModVersion({})), checked: false };
    } catch (e) {
        info.value = { ...info.value, error: '读取本地版本失败，可直接点「检查更新」' };
    }
};

// 只有点这个按钮才真的去查 GitHub
const check = async () => {
    checking.value = true;
    try {
        info.value = unwrap(await getWafModVersion({ check: 1 }));
        if (!info.value.has_update) {
            phase.value = '';
        }
    } catch (e: any) {
        info.value = { ...info.value, checked: true, error: e?.message || '检查失败' };
    } finally {
        checking.value = false;
    }
};

const startUpgrade = async () => {
    if (!info.value.latest) return;
    starting.value = true;
    try {
        const res = unwrap(await postWafModUpgrade({ tag: info.value.latest }));
        if (res.error) {
            info.value = { ...info.value, checked: true, error: res.error };
            phase.value = '';
            return;
        }
        phase.value = 'running';
        status.value = {};
        stopPoll();
        // 面板马上会重启，轮询失败属正常，忽略错误继续等
        timer = setInterval(poll, 2000);
    } catch (e: any) {
        info.value = { ...info.value, checked: true, error: e?.message || '启动更新失败' };
        phase.value = '';
    } finally {
        starting.value = false;
    }
};

const poll = async () => {
    try {
        const res = unwrap(await getWafModUpgradeStatus());
        status.value = res;
        if (res.finished) {
            stopPoll();
            doneOk.value = res.rc === 0;
            phase.value = 'done';
            if (res.current) info.value.current = res.current;
            if (doneOk.value) info.value.has_update = false;
        }
    } catch (e) {
        // 服务重启中，忽略
    }
};

const reloadPage = () => window.location.reload();
const onClosed = () => {
    stopPoll();
    phase.value = '';
};
onBeforeUnmount(stopPoll);
</script>

<style scoped>
.mod-upgrade-root {
    display: inline-flex;
    align-items: center;
}
.mod-link {
    margin-left: 12px;
}
.mod-row {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 10px;
}
.mod-label {
    color: var(--el-text-color-secondary);
}
.mod-sub {
    color: var(--el-text-color-secondary);
    font-size: 12px;
}
.mod-gap {
    margin-top: 12px;
}
.mod-actions {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
}
.mod-notes {
    margin-top: 8px;
    padding: 8px 10px;
    max-height: 180px;
    overflow: auto;
    background: var(--el-fill-color-light);
    border-radius: 4px;
    white-space: pre-wrap;
    font-size: 12px;
    line-height: 1.6;
}
.mod-cross-tip {
    white-space: pre-wrap;
    line-height: 1.6;
}
.mod-log {
    margin-top: 10px;
    padding: 8px 10px;
    max-height: 200px;
    overflow: auto;
    background: var(--el-fill-color-light);
    border-radius: 4px;
    font-size: 12px;
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-all;
}
</style>
