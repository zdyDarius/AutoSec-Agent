<template>
  <AppLayout>
    <div class="mx-auto max-w-[1400px] space-y-5">
      <section class="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 class="text-xl font-semibold text-slate-100">安全报告中心</h1>
          <p class="mt-1 text-xs text-slate-500">已完成评估的合规报告 · 在线预览 · PDF / HTML / Markdown 导出</p>
        </div>
        <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
      </section>

      <section class="grid gap-4 md:grid-cols-3">
        <div class="panel p-4">
          <div class="text-[11px] uppercase tracking-[0.18em] text-slate-500">Completed Reports</div>
          <div class="stat-value mt-2">{{ reports.length }}</div>
          <div class="mt-1 text-[11px] text-slate-500">可导出报告数量</div>
        </div>
        <div class="panel p-4">
          <div class="text-[11px] uppercase tracking-[0.18em] text-slate-500">Average Score</div>
          <div class="stat-value mt-2">{{ averageScore }}</div>
          <div class="mt-1 text-[11px] text-slate-500">已完成任务平均分</div>
        </div>
        <div class="panel p-4">
          <div class="text-[11px] uppercase tracking-[0.18em] text-slate-500">Critical Projects</div>
          <div class="stat-value mt-2 text-rose-300">{{ criticalCount }}</div>
          <div class="mt-1 text-[11px] text-slate-500">风险等级为极高危的工程</div>
        </div>
      </section>

      <section class="panel overflow-hidden">
        <div class="panel-title">
          <div class="flex items-center gap-2">
            <el-icon class="text-cyan-300"><Document /></el-icon>
            <span>报告归档</span>
          </div>
          <el-input v-model="keyword" size="small" placeholder="搜索项目名称" clearable class="!w-[200px]" />
        </div>
        <el-table :data="filtered" v-loading="loading" style="width: 100%" empty-text="暂无已完成评估的项目">
          <el-table-column label="项目" min-width="220">
            <template #default="{ row }">
              <div class="text-sm font-medium text-slate-200">{{ row.name }}</div>
              <div class="mt-0.5 font-mono text-[10px] text-slate-500">
                {{ row.latest_task?.id?.slice(0, 12) }} · {{ row.tech_stack?.language || '-' }}
              </div>
            </template>
          </el-table-column>
          <el-table-column label="技术栈" min-width="150">
            <template #default="{ row }">
              <span class="text-xs text-slate-300">
                {{ row.tech_stack?.language || '-' }} / {{ row.tech_stack?.framework || '-' }}
              </span>
            </template>
          </el-table-column>
          <el-table-column label="安全评分" width="120">
            <template #default="{ row }">
              <span class="font-mono text-lg" :class="scoreColor(row.latest_task?.security_score)">
                {{ row.latest_task?.security_score ?? '—' }}
              </span>
            </template>
          </el-table-column>
          <el-table-column label="风险等级" width="110">
            <template #default="{ row }">
              <span :class="['tag-pill border', riskColor(row.latest_task?.risk_level)]">
                {{ riskLabel(row.latest_task?.risk_level) }}
              </span>
            </template>
          </el-table-column>
          <el-table-column label="漏洞 / 已验证" width="140">
            <template #default="{ row }">
              <span class="font-mono text-xs text-slate-300">
                {{ row.vulnerability_counts?.total || 0 }} /
                <span class="text-emerald-300">{{ row.vulnerability_counts?.verified || 0 }}</span>
              </span>
            </template>
          </el-table-column>
          <el-table-column label="完成时间" width="170">
            <template #default="{ row }">
              <span class="text-[11px] text-slate-400">{{ formatTime(row.latest_task?.finished_at) }}</span>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="200" fixed="right">
            <template #default="{ row }">
              <div class="flex gap-1">
                <el-button size="small" type="primary" link @click="openReport(row.latest_task.id)">查看</el-button>
                <el-button size="small" link @click="exportReport(row.latest_task.id, 'pdf')">PDF</el-button>
                <el-button size="small" link @click="exportReport(row.latest_task.id, 'html')">HTML</el-button>
                <el-button size="small" link @click="exportReport(row.latest_task.id, 'md')">MD</el-button>
              </div>
            </template>
          </el-table-column>
        </el-table>
      </section>
    </div>
  </AppLayout>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Document, Refresh } from '@element-plus/icons-vue'
import AppLayout from '@/layouts/AppLayout.vue'
import { api } from '@/api'
import type { Project } from '@/api/types'
import { formatTime, riskColor, riskLabel } from '@/utils/format'

const router = useRouter()
const loading = ref(false)
const projects = ref<Project[]>([])
const keyword = ref('')

const reports = computed(() =>
  projects.value.filter((project) => project.latest_task?.status === 'completed'),
)
const filtered = computed(() =>
  reports.value.filter((project) =>
    keyword.value ? project.name.toLowerCase().includes(keyword.value.toLowerCase()) : true,
  ),
)
const averageScore = computed(() => {
  const scores = reports.value
    .map((project) => project.latest_task?.security_score)
    .filter((score): score is number => typeof score === 'number')
  if (!scores.length) return '—'
  return Math.round(scores.reduce((sum, score) => sum + score, 0) / scores.length)
})
const criticalCount = computed(
  () => reports.value.filter((project) => project.latest_task?.risk_level === 'critical').length,
)

function scoreColor(score?: number | null): string {
  if (score === null || score === undefined) return 'text-slate-400'
  if (score >= 80) return 'text-emerald-300'
  if (score >= 60) return 'text-amber-300'
  return 'text-rose-300'
}

async function load() {
  loading.value = true
  try {
    const data = await api.listProjects({ page: 1, size: 100 })
    projects.value = data.items
  } catch (error: any) {
    ElMessage.error(error?.message || '加载失败')
  } finally {
    loading.value = false
  }
}

function openReport(taskId: string) {
  router.push({ name: 'report', params: { taskId } })
}

async function exportReport(taskId: string, format: 'pdf' | 'html' | 'md') {
  try {
    const blob = await api.exportReport(taskId, format)
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `autosec-report-${taskId.slice(0, 8)}.${format}`
    link.click()
    URL.revokeObjectURL(url)
  } catch (error: any) {
    ElMessage.error(error?.message || '导出失败')
  }
}

onMounted(load)
</script>
