<template>
  <AppLayout>
    <div class="mx-auto max-w-[1500px] space-y-5">
      <section class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-3">
          <el-button :icon="ArrowLeft" circle size="small" @click="router.push({ name: 'workbench', params: { taskId } })" />
          <div>
            <h1 class="text-lg font-semibold text-slate-100">安全报告中心</h1>
            <p class="mt-0.5 text-[11px] text-slate-500">
              {{ report?.json?.project?.name || '加载中…' }} · 结构化合规报告与多格式导出
            </p>
          </div>
        </div>
        <div class="flex items-center gap-2">
          <el-dropdown v-if="auth.canExport" @command="exportAs">
            <el-button type="primary" :loading="exporting !== ''">
              导出报告 <el-icon class="ml-1"><ArrowDown /></el-icon>
            </el-button>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item command="pdf">PDF 文档</el-dropdown-item>
                <el-dropdown-item command="html">HTML 网页</el-dropdown-item>
                <el-dropdown-item command="md">Markdown 源文件</el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
          <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
        </div>
      </section>

      <section v-if="report" class="grid gap-4 xl:grid-cols-[300px_minmax(0,1fr)]">
        <div class="space-y-4">
          <div class="panel p-4">
            <div class="flex items-center justify-between">
              <span class="text-sm font-medium text-slate-200">综合安全评分</span>
              <span :class="['tag-pill border', riskColor(report.json.risk_level)]">
                {{ report.json.risk_label }}
              </span>
            </div>
            <div ref="gaugeRef" class="mt-1 h-[190px] w-full"></div>
            <div class="grid grid-cols-2 gap-2 text-center text-[11px]">
              <div class="rounded-lg border border-slate-800 bg-slate-900/40 py-2">
                <div class="font-mono text-lg text-rose-300">{{ report.json.counts?.by_severity?.critical || 0 }}</div>
                <div class="text-slate-500">极高危</div>
              </div>
              <div class="rounded-lg border border-slate-800 bg-slate-900/40 py-2">
                <div class="font-mono text-lg text-orange-300">{{ report.json.counts?.by_severity?.high || 0 }}</div>
                <div class="text-slate-500">高危</div>
              </div>
              <div class="rounded-lg border border-slate-800 bg-slate-900/40 py-2">
                <div class="font-mono text-lg text-emerald-300">{{ report.json.counts?.verified || 0 }}</div>
                <div class="text-slate-500">已验证</div>
              </div>
              <div class="rounded-lg border border-slate-800 bg-slate-900/40 py-2">
                <div class="font-mono text-lg text-slate-300">{{ report.json.counts?.total || 0 }}</div>
                <div class="text-slate-500">漏洞总数</div>
              </div>
            </div>
          </div>

          <div class="panel p-4">
            <div class="mb-3 text-sm font-medium text-slate-200">漏洞类型分布</div>
            <div ref="categoryRef" class="h-[230px] w-full"></div>
          </div>

          <div class="panel p-4 text-[11px] leading-6 text-slate-400">
            <div class="mb-2 flex items-center gap-2 text-slate-200">
              <el-icon class="text-cyan-300"><InfoFilled /></el-icon> 报告说明
            </div>
            动态验证在隔离沙箱中执行无害探针，不包含写入、删除、外连或持久化操作。
            未通过验证的疑似项已自动降级，避免静态误报干扰修复优先级。
          </div>
        </div>

        <div class="panel flex min-h-[70vh] flex-col overflow-hidden">
          <div class="panel-title">
            <div class="flex items-center gap-2">
              <el-icon class="text-cyan-300"><Document /></el-icon>
              <span>报告全文</span>
            </div>
            <div class="flex items-center gap-3 text-[10px] text-slate-500">
              <span>{{ report.json.execution?.agent_summary?.length || 0 }} 个 Agent 阶段</span>
              <span>验证率 {{ report.json.verified_ratio }}%</span>
            </div>
          </div>
          <div class="min-h-0 flex-1 overflow-y-auto px-8 py-6">
            <article class="markdown-body" v-html="renderedMarkdown"></article>
          </div>
        </div>
      </section>
      <el-skeleton v-else :rows="10" animated />
    </div>
  </AppLayout>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import * as echarts from 'echarts'
import MarkdownIt from 'markdown-it'
import { ElMessage } from 'element-plus'
import { ArrowDown, ArrowLeft, Document, InfoFilled, Refresh } from '@element-plus/icons-vue'
import AppLayout from '@/layouts/AppLayout.vue'
import { api } from '@/api'
import type { ReportResponse } from '@/api/types'
import { useAuthStore } from '@/stores/authStore'
import { categoryLabel, riskColor } from '@/utils/format'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const taskId = String(route.params.taskId)
const report = ref<ReportResponse | null>(null)
const loading = ref(false)
const exporting = ref('')
const gaugeRef = ref<HTMLElement | null>(null)
const categoryRef = ref<HTMLElement | null>(null)
let gauge: echarts.ECharts | null = null
let category: echarts.ECharts | null = null
const md = new MarkdownIt({ html: false, linkify: true, typographer: true })

const renderedMarkdown = computed(() => (report.value ? md.render(report.value.markdown) : ''))

async function load() {
  loading.value = true
  try {
    report.value = await api.report(taskId)
    await nextTick()
    renderCharts()
  } catch (error: any) {
    ElMessage.error(error?.message || '报告加载失败')
  } finally {
    loading.value = false
  }
}

function renderCharts() {
  if (!report.value) return
  const score = Number(report.value.json.score ?? 0)
  if (gaugeRef.value) {
    gauge = gauge || echarts.init(gaugeRef.value)
    gauge.setOption({
      series: [
        {
          type: 'gauge',
          startAngle: 210,
          endAngle: -30,
          min: 0,
          max: 100,
          progress: { show: true, width: 12, itemStyle: { color: score >= 80 ? '#34d399' : score >= 60 ? '#fbbf24' : '#f43f5e' } },
          axisLine: { lineStyle: { width: 12, color: [[1, '#1e293b']] } },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          pointer: { show: false },
          detail: {
            valueAnimation: true,
            offsetCenter: [0, '0%'],
            fontSize: 36,
            fontFamily: 'JetBrains Mono, monospace',
            color: '#f8fafc',
            formatter: '{value}',
          },
          data: [{ value: score }],
        },
      ],
    })
  }
  if (categoryRef.value) {
    category = category || echarts.init(categoryRef.value)
    const dist = report.value.json.counts?.by_category || {}
    const entries = Object.entries(dist).sort((a, b) => Number(b[1]) - Number(a[1]))
    category.setOption({
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, backgroundColor: '#0f172a', borderColor: '#1e293b', textStyle: { color: '#e2e8f0' } },
      grid: { left: 95, right: 20, top: 10, bottom: 20 },
      xAxis: {
        type: 'value',
        minInterval: 1,
        axisLabel: { color: '#94a3b8', fontSize: 10 },
        splitLine: { lineStyle: { color: 'rgba(51,65,85,0.3)' } },
      },
      yAxis: {
        type: 'category',
        data: entries.map(([key]) => categoryLabel(key)),
        axisLabel: { color: '#cbd5e1', fontSize: 10 },
        axisLine: { lineStyle: { color: '#1e293b' } },
      },
      series: [
        {
          type: 'bar',
          barWidth: 12,
          itemStyle: {
            borderRadius: [0, 6, 6, 0],
            color: new echarts.graphic.LinearGradient(0, 0, 1, 0, [
              { offset: 0, color: '#0891b2' },
              { offset: 1, color: '#22d3ee' },
            ]),
          },
          data: entries.map(([, value]) => value),
        },
      ],
    })
  }
}

async function exportAs(format: string) {
  exporting.value = format
  try {
    const blob = await api.exportReport(taskId, format as 'pdf' | 'html' | 'md')
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `autosec-report-${taskId.slice(0, 8)}.${format}`
    link.click()
    URL.revokeObjectURL(url)
    ElMessage.success(`已导出 ${format.toUpperCase()} 报告`)
  } catch (error: any) {
    ElMessage.error(error?.message || '导出失败')
  } finally {
    exporting.value = ''
  }
}

function resize() {
  gauge?.resize()
  category?.resize()
}

onMounted(async () => {
  await load()
  window.addEventListener('resize', resize)
})
onBeforeUnmount(() => {
  window.removeEventListener('resize', resize)
  gauge?.dispose()
  category?.dispose()
})
</script>
