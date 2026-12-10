<template>
  <AppLayout>
    <div v-if="detail" class="workbench-shell mx-auto flex max-w-[1800px] flex-col gap-2.5">
      <!-- Header -->
      <section class="flex shrink-0 flex-wrap items-center justify-between gap-3">
        <div class="flex min-w-0 items-center gap-3">
          <el-button :icon="ArrowLeft" circle size="small" @click="router.push('/')" />
          <div class="min-w-0">
            <div class="flex items-center gap-2">
              <h1 class="truncate text-lg font-semibold text-slate-100">{{ detail.project.name }}</h1>
              <span :class="['tag-pill border', statusBadge]">{{ statusMeta[detail.task.status]?.label }}</span>
            </div>
            <div class="mt-0.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-500">
              <span class="font-mono">TASK {{ detail.task.id.slice(0, 8) }}</span>
              <span>{{ detail.project.tech_stack?.language || '-' }} / {{ detail.project.tech_stack?.framework || '-' }}</span>
              <span>沙箱 #{{ detail.task.sandbox_seq }}</span>
              <span>开始 {{ formatTime(detail.task.started_at) }}</span>
            </div>
          </div>
        </div>
        <div class="flex items-center gap-2">
          <div class="panel flex items-center gap-4 px-3 py-1.5">
            <div class="text-center">
              <div class="font-mono text-lg text-slate-100">{{ detail.task.security_score ?? '—' }}</div>
              <div class="text-[10px] text-slate-500">安全评分</div>
            </div>
            <div class="h-7 w-px bg-slate-700/60"></div>
            <div class="text-center">
              <div :class="['tag-pill border', riskColor(detail.task.risk_level)]">{{ riskLabel(detail.task.risk_level) }}</div>
              <div class="mt-0.5 text-[10px] text-slate-500">风险等级</div>
            </div>
            <div class="h-7 w-px bg-slate-700/60"></div>
            <div class="text-center">
              <div class="font-mono text-sm text-emerald-300">{{ verifiedVulns.length }}/{{ vulns.length }}</div>
              <div class="text-[10px] text-slate-500">动态验证</div>
            </div>
          </div>
          <el-button
            v-if="taskActive && ['security_engineer', 'admin'].includes(auth.role || '')"
            type="danger"
            plain
            :loading="stopping"
            @click="stopTask"
          >
            终止评估
          </el-button>
          <el-button :icon="Refresh" :loading="loading" @click="refresh">刷新</el-button>
          <el-button type="primary" :disabled="detail.task.status !== 'completed'" @click="router.push({ name: 'report', params: { taskId } })">
            查看报告
          </el-button>
        </div>
      </section>

      <PipelineStepper
        class="shrink-0"
        :current-stage="detail.task.current_stage"
        :status="detail.task.status"
        :stages="detail.stages"
      />

      <!-- Main area -->
      <section :class="mainGridClass">
        <!-- Vuln list -->
        <div class="panel flex h-[340px] min-h-0 flex-col overflow-hidden xl:h-auto">
          <div class="panel-title">
            <div class="flex items-center gap-2">
              <el-icon class="text-rose-300"><Warning /></el-icon>
              <span>漏洞发现</span>
              <span class="font-mono text-[10px] font-normal text-slate-500">{{ vulns.length }}</span>
            </div>
            <el-select v-model="filter" size="small" class="!w-[92px]">
              <el-option label="全部" value="" />
              <el-option label="已验证" value="Verified" />
              <el-option label="疑似" value="Unverified" />
            </el-select>
          </div>
          <div class="min-h-0 flex-1 space-y-2 overflow-y-auto p-2">
            <button
              v-for="vuln in filteredVulns"
              :key="vuln.id"
              :class="[
                'w-full rounded-lg border p-2.5 text-left transition',
                store.selectedVulnId === vuln.id
                  ? 'border-cyan-400/50 bg-cyan-400/[0.07] shadow-glow'
                  : 'border-slate-800/80 bg-slate-900/30 hover:border-slate-600',
              ]"
              @click="store.selectVulnerability(vuln.id)"
            >
              <div class="flex items-center justify-between gap-2">
                <span class="font-mono text-[10px] text-slate-500">{{ vuln.vuln_code }}</span>
                <div class="flex items-center gap-1">
                  <SeverityTag :severity="vuln.severity" />
                  <span
                    :class="[
                      'tag-pill border',
                      vuln.verify_status === 'Verified'
                        ? 'border-emerald-400/30 bg-emerald-400/10 text-emerald-300'
                        : 'border-slate-600 bg-slate-800/60 text-slate-400',
                    ]"
                  >
                    {{ verifyLabel(vuln.verify_status) }}
                  </span>
                </div>
              </div>
              <div class="mt-1 line-clamp-2 text-xs font-medium leading-5 text-slate-200">{{ vuln.title }}</div>
              <div class="mt-1 flex items-center justify-between text-[10px] text-slate-500">
                <span class="font-mono">{{ categoryLabel(vuln.category) }}</span>
                <span class="font-mono">CVSS {{ vuln.cvss_score.toFixed(1) }}</span>
              </div>
              <div class="mt-1 truncate font-mono text-[10px] text-slate-600">
                {{ vuln.file_path }}:{{ vuln.start_line }}
              </div>
            </button>
            <div v-if="!filteredVulns.length" class="px-3 py-10 text-center text-xs text-slate-500">
              {{ loading ? '正在读取评估结果…' : '暂无符合条件的漏洞' }}
            </div>
          </div>
        </div>

        <!-- Detail -->
        <div class="panel flex h-[560px] min-h-0 flex-col overflow-hidden xl:h-auto">
          <div class="flex shrink-0 items-center gap-1 border-b border-slate-800/60 px-2 py-1.5">
            <button
              v-for="tab in tabs"
              :key="tab.key"
              :class="[
                'rounded-md px-3 py-1.5 text-xs transition',
                activeTab === tab.key
                  ? 'bg-cyan-400/10 text-cyan-200'
                  : 'text-slate-500 hover:text-slate-300',
              ]"
              @click="activeTab = tab.key"
            >
              {{ tab.label }}
            </button>
            <div class="ml-auto pr-2 text-[10px] text-slate-600" v-if="store.currentVuln">
              {{ store.currentVuln.verify_status === 'Verified' ? '✅ 已通过沙箱动态验证' : '⚠ 仅为静态疑似，未通过 PoC 验证' }}
            </div>
          </div>
          <div class="relative flex min-h-0 flex-1 flex-col overflow-hidden">
            <template v-if="store.currentVuln">
              <TaintCodeViewer
                v-if="activeTab === 'taint'"
                :vuln="store.currentVuln"
                :project-id="detail.project.id"
                :active-step="store.activeTaintStep"
                @update:active-step="store.activeTaintStep = $event"
              />
              <div v-else-if="activeTab === 'evidence'" class="h-full min-h-0 overflow-y-auto p-4">
                <template v-if="store.currentVuln.poc_evidence">
                  <div class="mb-3 grid grid-cols-1 gap-2 text-[11px] sm:grid-cols-2">
                    <div class="rounded-lg border border-slate-800 bg-slate-900/40 p-2.5">
                      <div class="text-slate-500">目标端点</div>
                      <div class="mt-1 break-all font-mono text-cyan-200">
                        {{ store.currentVuln.poc_evidence.http_method }} {{ store.currentVuln.poc_evidence.target_endpoint }}
                      </div>
                    </div>
                    <div class="rounded-lg border border-slate-800 bg-slate-900/40 p-2.5">
                      <div class="text-slate-500">命中特征 / 耗时</div>
                      <div class="mt-1 break-all font-mono text-emerald-300">
                        {{ store.currentVuln.poc_evidence.matched_signature }}
                        <span class="text-slate-500">· {{ store.currentVuln.poc_evidence.execution_time_ms }}ms</span>
                      </div>
                    </div>
                  </div>
                  <div class="mb-2 text-[11px] text-slate-500">Raw Request</div>
                  <pre class="mb-4 whitespace-pre-wrap break-all rounded-lg border border-slate-800 bg-[#04070f] p-3 font-mono text-[11px] leading-5 text-slate-300">{{ store.currentVuln.poc_evidence.raw_request }}</pre>
                  <div class="mb-2 text-[11px] text-slate-500">Raw Response</div>
                  <pre class="whitespace-pre-wrap break-all rounded-lg border border-slate-800 bg-[#04070f] p-3 font-mono text-[11px] leading-5 text-emerald-200/80">{{ store.currentVuln.poc_evidence.raw_response }}</pre>
                  <div v-if="store.currentVuln.poc_evidence.note" class="mt-3 text-[11px] text-slate-500">
                    {{ store.currentVuln.poc_evidence.note }}
                  </div>
                </template>
                <el-empty v-else description="该漏洞尚未通过动态验证，无 PoC 报文证据" :image-size="70" />
              </div>
              <PatchDiffViewer
                v-else-if="activeTab === 'patch'"
                :vuln="store.currentVuln"
                :project-id="detail.project.id"
              />
              <div v-else class="h-full min-h-0">
                <AttackGraph :chains="chains" :selected-vuln-id="store.selectedVulnId" @select-vuln="onGraphSelect" />
              </div>
            </template>
            <el-empty v-else description="从左侧选择漏洞查看污点轨迹与证据" :image-size="80" />
          </div>
        </div>

        <!-- Attack graph -->
        <div v-if="isWide" class="h-[460px] min-h-0 xl:h-auto">
          <AttackGraph :chains="chains" :selected-vuln-id="store.selectedVulnId" @select-vuln="onGraphSelect" />
        </div>
      </section>

      <!-- Log terminal -->
      <section
        class="flex shrink-0 flex-col"
        :style="{ height: terminalOpen ? `${terminalHeight}px` : '44px' }"
      >
        <template v-if="terminalOpen">
          <div
            class="group flex h-2 shrink-0 cursor-row-resize items-center justify-center rounded-t-lg bg-slate-800/50 transition hover:bg-cyan-500/20"
            title="拖拽调整终端高度，双击复位"
            @pointerdown="startResize"
            @dblclick="resetTerminalHeight"
          >
            <span class="h-0.5 w-10 rounded-full bg-slate-600 group-hover:bg-cyan-400/70"></span>
          </div>
          <div class="relative min-h-0 flex-1">
            <LogTerminal :logs="stream.logs.value" :metrics="stream.metrics.value" />
            <el-button size="small" text class="!absolute right-3 top-2 z-10" @click="terminalOpen = false">收起</el-button>
          </div>
        </template>
        <div v-else class="panel flex h-[44px] items-center justify-between px-4">
          <div class="flex items-center gap-2 text-xs text-slate-400">
            <el-icon class="text-cyan-300"><Monitor /></el-icon>
            实时执行终端
            <span class="font-mono text-[10px] text-slate-600">{{ stream.logs.value.length }} lines</span>
            <span :class="['tag-pill', stream.connected.value ? 'text-emerald-300' : 'text-slate-500']">
              {{ stream.connected.value ? '● SSE 已连接' : '○ 已断开' }}
            </span>
          </div>
          <el-button size="small" text @click="terminalOpen = true">展开</el-button>
        </div>
      </section>
    </div>

    <div v-else class="flex h-[70vh] items-center justify-center">
      <el-skeleton :rows="8" animated class="w-full max-w-4xl" />
    </div>
  </AppLayout>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { ArrowLeft, Monitor, Refresh, Warning } from '@element-plus/icons-vue'
import AppLayout from '@/layouts/AppLayout.vue'
import PipelineStepper from '@/components/PipelineStepper.vue'
import LogTerminal from '@/components/LogTerminal.vue'
import TaintCodeViewer from '@/components/TaintCodeViewer.vue'
import PatchDiffViewer from '@/components/PatchDiffViewer.vue'
import AttackGraph from '@/components/AttackGraph.vue'
import SeverityTag from '@/components/SeverityTag.vue'
import { api } from '@/api'
import type { AttackChain, TaskDetail, Vulnerability } from '@/api/types'
import { useAuthStore } from '@/stores/authStore'
import { useWorkbenchStore } from '@/stores/workbenchStore'
import { useTaskStream } from '@/composables/useTaskStream'
import {
  categoryLabel,
  formatTime,
  riskColor,
  riskLabel,
  statusMeta,
  verifyLabel,
} from '@/utils/format'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const store = useWorkbenchStore()
const taskId = String(route.params.taskId)

const detail = ref<TaskDetail | null>(null)
const vulns = ref<Vulnerability[]>([])
const chains = ref<AttackChain[]>([])
const loading = ref(false)
const stopping = ref(false)
const filter = ref('')
const activeTab = ref<'taint' | 'evidence' | 'patch' | 'graph'>('taint')
const terminalOpen = ref(true)
const DEFAULT_TERMINAL_HEIGHT = Math.min(
  200,
  Math.max(120, Math.round(window.innerHeight * 0.15)),
)
const terminalHeight = ref(readTerminalHeight())
const wideQuery = window.matchMedia('(min-width: 1536px)')
const isWide = ref(wideQuery.matches)
const tabs = computed(() => [
  { key: 'taint' as const, label: '污点轨迹' },
  { key: 'evidence' as const, label: 'PoC 证据' },
  { key: 'patch' as const, label: '修复补丁' },
  ...(isWide.value ? [] : [{ key: 'graph' as const, label: '攻击拓扑' }]),
])
const mainGridClass = computed(() =>
  isWide.value
    ? 'grid min-h-0 flex-1 grid-cols-1 gap-3 xl:grid-cols-[300px_minmax(0,1fr)_380px] xl:gap-4'
    : 'grid min-h-0 flex-1 grid-cols-1 gap-3 xl:grid-cols-[280px_minmax(0,1fr)] xl:gap-4',
)
const stream = useTaskStream(() => taskId)
let timer: number | null = null

function onWideChange(event: MediaQueryListEvent) {
  isWide.value = event.matches
  if (event.matches && activeTab.value === 'graph') {
    activeTab.value = 'taint'
  }
}

function readTerminalHeight(): number {
  try {
    const raw = Number(localStorage.getItem('autosec-terminal-height'))
    if (Number.isFinite(raw) && raw >= 120) {
      return Math.min(raw, Math.round(window.innerHeight * 0.5))
    }
  } catch {
    /* ignore */
  }
  return DEFAULT_TERMINAL_HEIGHT
}

function persistTerminalHeight() {
  try {
    localStorage.setItem('autosec-terminal-height', String(terminalHeight.value))
  } catch {
    /* ignore */
  }
}

function startResize(event: PointerEvent) {
  if (!terminalOpen.value) return
  event.preventDefault()
  const startY = event.clientY
  const startHeight = terminalHeight.value
  const maxHeight = Math.min(560, Math.round(window.innerHeight * 0.6))
  const onMove = (moveEvent: PointerEvent) => {
    terminalHeight.value = Math.min(
      maxHeight,
      Math.max(120, startHeight + (startY - moveEvent.clientY)),
    )
  }
  const onUp = () => {
    window.removeEventListener('pointermove', onMove)
    window.removeEventListener('pointerup', onUp)
    document.body.style.userSelect = ''
    persistTerminalHeight()
  }
  document.body.style.userSelect = 'none'
  window.addEventListener('pointermove', onMove)
  window.addEventListener('pointerup', onUp)
}

function resetTerminalHeight() {
  terminalHeight.value = DEFAULT_TERMINAL_HEIGHT
  persistTerminalHeight()
}

const taskActive = computed(() => detail.value?.task.status === 'running' || detail.value?.task.status === 'created')
const verifiedVulns = computed(() => vulns.value.filter((vuln) => vuln.verify_status === 'Verified'))
const filteredVulns = computed(() =>
  vulns.value.filter((vuln) => (filter.value ? vuln.verify_status === filter.value : true)),
)
const statusBadge = computed(() => {
  switch (detail.value?.task.status) {
    case 'completed':
      return 'border-emerald-400/30 bg-emerald-400/10 text-emerald-300'
    case 'running':
      return 'border-cyan-400/30 bg-cyan-400/10 text-cyan-300'
    case 'failed':
      return 'border-rose-400/30 bg-rose-400/10 text-rose-300'
    case 'stopped':
      return 'border-amber-400/30 bg-amber-400/10 text-amber-300'
    default:
      return 'border-slate-600 bg-slate-800/60 text-slate-300'
  }
})

async function refresh() {
  loading.value = true
  try {
    const [detailData, vulnData, chainData] = await Promise.all([
      api.taskDetail(taskId),
      api.vulnerabilities(taskId),
      api.attackChains(taskId),
    ])
    detail.value = detailData
    vulns.value = vulnData
    chains.value = chainData
    store.vulnerabilities = vulnData
    store.attackChains = chainData
    if (!store.selectedVulnId && vulnData.length) {
      const preferred = vulnData.find((vuln) => vuln.verify_status === 'Verified') || vulnData[0]
      store.selectVulnerability(preferred.id)
    } else if (store.selectedVulnId && !vulnData.some((vuln) => vuln.id === store.selectedVulnId)) {
      store.selectVulnerability(vulnData[0]?.id || null)
    }
    if (!taskActive.value && timer !== null) {
      window.clearInterval(timer)
      timer = null
    }
  } catch (error: any) {
    ElMessage.error(error?.message || '加载任务失败')
  } finally {
    loading.value = false
  }
}

async function stopTask() {
  await ElMessageBox.confirm(
    '终止后沙箱会立即销毁，已产出的阶段性漏洞与日志会保留。确认终止？',
    '终止评估任务',
    { type: 'warning', confirmButtonText: '终止', cancelButtonText: '取消' },
  )
  stopping.value = true
  try {
    await api.stopTask(taskId)
    ElMessage.success('任务已终止')
    await refresh()
  } catch (error: any) {
    ElMessage.error(error?.message || '终止失败')
  } finally {
    stopping.value = false
  }
}

function onGraphSelect(vulnId: string | null) {
  if (!vulnId) return
  store.selectVulnerability(vulnId)
  activeTab.value = 'taint'
}

watch(
  () => store.selectedVulnId,
  () => {
    if (store.currentVuln && store.activeTaintStep >= store.currentVuln.taint_path.length) {
      store.activeTaintStep = 0
    }
  },
)

onMounted(async () => {
  store.reset()
  wideQuery.addEventListener('change', onWideChange)
  await refresh()
  stream.start()
  timer = window.setInterval(() => {
    if (taskActive.value && !document.hidden) refresh()
  }, 3000)
})

onBeforeUnmount(() => {
  wideQuery.removeEventListener('change', onWideChange)
  if (timer !== null) window.clearInterval(timer)
  stream.stop()
  store.reset()
})
</script>
