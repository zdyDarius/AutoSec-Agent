<template>
  <div class="panel flex h-full min-h-0 flex-col overflow-hidden">
    <div class="panel-title">
      <div class="flex items-center gap-2">
        <el-icon class="text-cyan-300"><Monitor /></el-icon>
        <span>实时执行终端</span>
        <span class="font-mono text-[10px] font-normal text-slate-500">{{ logs.length }} lines</span>
      </div>
      <div class="flex items-center gap-2">
        <el-select v-model="levelFilter" size="small" class="!w-[90px]" placeholder="级别">
          <el-option label="全部级别" value="" />
          <el-option v-for="level in levels" :key="level" :label="level" :value="level" />
        </el-select>
        <el-select v-model="agentFilter" size="small" class="!w-[132px]" placeholder="Agent">
          <el-option label="全部 Agent" value="" />
          <el-option v-for="agent in agents" :key="agent" :label="agent" :value="agent" />
        </el-select>
        <el-input v-model="keyword" size="small" class="!w-[150px]" placeholder="关键字" clearable />
        <el-button size="small" :type="locked ? 'primary' : 'default'" @click="locked = !locked">
          {{ locked ? '已锁定' : '锁定滚动' }}
        </el-button>
        <el-button size="small" @click="copyAll">复制</el-button>
      </div>
    </div>
    <div ref="scroller" class="min-h-0 flex-1 overflow-y-auto bg-[#04070f]/80 py-1">
      <div v-if="!filtered.length" class="px-4 py-8 text-center font-mono text-xs text-slate-600">
        等待 Agent 输出…
      </div>
      <div v-for="log in visibleLogs" :key="log.id" class="log-line">
        <span class="log-time">{{ timeOnly(log.timestamp) }}</span>
        <span :class="['shrink-0 w-[68px]', `log-${log.level}`]">{{ log.level }}</span>
        <span class="log-agent">[{{ log.agent }}]</span>
        <span :class="['min-w-0 break-all', `log-${log.level}`]" v-html="highlight(log.message)"></span>
      </div>
    </div>
    <div class="flex items-center justify-between border-t border-slate-800/60 px-3 py-1.5 text-[10px] text-slate-500">
      <span>SSE · Last-Event-ID 自动续传</span>
      <span class="font-mono">CPU {{ metrics.cpu_percent ?? 0 }}% · MEM {{ metrics.memory_mb ?? 0 }}MB</span>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { Monitor } from '@element-plus/icons-vue'
import type { LogEvent } from '@/api/types'

const props = withDefaults(
  defineProps<{
    logs: LogEvent[]
    metrics?: { cpu_percent?: number; memory_mb?: number }
  }>(),
  { metrics: () => ({}) },
)

const levelFilter = ref('')
const agentFilter = ref('')
const keyword = ref('')
const locked = ref(true)
const scroller = ref<HTMLElement | null>(null)
const levels = ['DEBUG', 'INFO', 'WARN', 'ERROR']

const agents = computed(() => Array.from(new Set(props.logs.map((log) => log.agent))))
const filtered = computed(() =>
  props.logs.filter((log) => {
    if (levelFilter.value && log.level !== levelFilter.value) return false
    if (agentFilter.value && log.agent !== agentFilter.value) return false
    if (keyword.value && !log.message.toLowerCase().includes(keyword.value.toLowerCase())) return false
    return true
  }),
)
const visibleLogs = computed(() => filtered.value.slice(-1500))

watch(
  () => props.logs.length,
  async () => {
    if (!locked.value) return
    await nextTick()
    if (scroller.value) scroller.value.scrollTop = scroller.value.scrollHeight
  },
)

function timeOnly(timestamp: string): string {
  const date = new Date(timestamp)
  if (Number.isNaN(date.getTime())) return '--:--:--'
  return date.toLocaleTimeString('zh-CN', { hour12: false })
}

function escapeHtml(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

function highlight(text: string): string {
  let safe = escapeHtml(text)
  if (keyword.value) {
    const regex = new RegExp(keyword.value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi')
    safe = safe.replace(regex, (match) => `<mark class="bg-cyan-400/30 text-cyan-100">${match}</mark>`)
  }
  return safe
}

async function copyAll() {
  const text = filtered.value.map((log) => `[${log.timestamp}] ${log.level} [${log.agent}] ${log.message}`).join('\n')
  await navigator.clipboard.writeText(text)
}
</script>
