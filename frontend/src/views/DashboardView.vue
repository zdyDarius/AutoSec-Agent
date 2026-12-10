<template>
  <AppLayout>
    <div class="mx-auto max-w-[1600px] space-y-5">
      <section class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold text-slate-100">项目概览大盘</h1>
          <p class="mt-1 text-xs text-slate-500">
            全局工程安全态势 · 最近评估任务 · 高危漏洞与验证覆盖率
          </p>
        </div>
        <div class="flex items-center gap-2">
          <el-button :icon="Refresh" :loading="loading" @click="reload">刷新</el-button>
          <el-button v-if="auth.canCreate" type="primary" :icon="Plus" @click="dialogVisible = true">
            新建评估项目
          </el-button>
        </div>
      </section>

      <section class="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <StatCard label="接入工程" :value="stats.project_count" hint="Git 仓库 + 源码压缩包" :icon="Folder" />
        <StatCard
          label="评估中任务"
          :value="stats.running_tasks"
          :hint="`累计 ${stats.task_count} 次评估`"
          :icon="DataAnalysis"
          accent="bg-cyan-400/60"
        />
        <StatCard
          label="高危漏洞"
          :value="stats.high_risk_count"
          hint="极高危 + 高危"
          :icon="Warning"
          accent="bg-rose-400/60"
          icon-color="text-rose-300/90"
        />
        <StatCard
          label="动态验证率"
          :value="`${stats.verified_ratio}%`"
          :hint="`已验证 ${stats.verified_count} / 共 ${stats.vulnerability_count}`"
          :icon="CircleCheck"
          accent="bg-emerald-400/60"
          icon-color="text-emerald-300/90"
        />
      </section>

      <section class="grid gap-4 xl:grid-cols-[1.1fr_0.9fr]">
        <div class="panel p-4">
          <div class="mb-2 flex items-center justify-between">
            <span class="text-sm font-medium text-slate-200">风险等级分布</span>
            <span class="text-[11px] text-slate-500">按最新任务结果聚合</span>
          </div>
          <div ref="riskChart" class="h-[240px] w-full"></div>
        </div>
        <div class="panel p-4">
          <div class="mb-2 flex items-center justify-between">
            <span class="text-sm font-medium text-slate-200">漏洞类型与严重度</span>
            <span class="text-[11px] text-slate-500">全部任务累计</span>
          </div>
          <div ref="severityChart" class="h-[240px] w-full"></div>
        </div>
      </section>

      <section class="panel overflow-hidden">
        <div class="panel-title">
          <div class="flex items-center gap-2">
            <el-icon class="text-cyan-300"><Folder /></el-icon>
            <span>代码工程项目</span>
          </div>
          <div class="flex items-center gap-2">
            <el-input
              v-model="filters.keyword"
              size="small"
              placeholder="项目名称"
              clearable
              class="!w-[180px]"
              @keyup.enter="loadProjects"
              @clear="loadProjects"
            />
            <el-select v-model="filters.status" size="small" class="!w-[130px]" placeholder="全部状态" @change="loadProjects">
              <el-option label="全部状态" value="" />
              <el-option label="评估中" value="running" />
              <el-option label="已完成" value="completed" />
              <el-option label="执行失败" value="failed" />
              <el-option label="已停止" value="stopped" />
            </el-select>
          </div>
        </div>
        <el-table :data="projects" style="width: 100%" v-loading="loading" empty-text="暂无项目，点击右上角新建评估项目">
          <el-table-column label="项目" min-width="220">
            <template #default="{ row }">
              <div class="flex items-center gap-3">
                <div class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-500/20 bg-cyan-500/5 font-mono text-xs text-cyan-300">
                  {{ (row.tech_stack?.language || '??').slice(0, 2).toUpperCase() }}
                </div>
                <div class="min-w-0">
                  <div class="truncate text-sm font-medium text-slate-200">{{ row.name }}</div>
                  <div class="truncate text-[11px] text-slate-500">
                    {{ row.source_type === 'git' ? row.git_url : '源码压缩包' }} · {{ row.total_lines?.toLocaleString() }} 行
                  </div>
                </div>
              </div>
            </template>
          </el-table-column>
          <el-table-column label="技术栈" min-width="170">
            <template #default="{ row }">
              <div class="text-xs text-slate-300">
                {{ row.tech_stack?.language || '-' }}
                <span class="text-slate-600">/</span>
                {{ row.tech_stack?.framework || '-' }}
              </div>
              <div class="mt-0.5 text-[10px] text-slate-500">
                {{ row.tech_stack?.build_tool || '-' }}
                <span v-if="row.tech_stack?.database && row.tech_stack?.database !== 'Unknown'">
                  · {{ row.tech_stack.database }}
                </span>
              </div>
            </template>
          </el-table-column>
          <el-table-column label="状态" width="110">
            <template #default="{ row }">
              <span
                :class="[
                  'tag-pill border',
                  row.latest_task?.status === 'completed'
                    ? 'border-emerald-400/30 bg-emerald-400/10 text-emerald-300'
                    : row.latest_task?.status === 'running'
                      ? 'border-cyan-400/30 bg-cyan-400/10 text-cyan-300'
                      : row.latest_task?.status === 'failed'
                        ? 'border-rose-400/30 bg-rose-400/10 text-rose-300'
                        : 'border-slate-600 bg-slate-800/50 text-slate-400',
                ]"
              >
                {{ statusText(row.latest_task?.status) }}
              </span>
            </template>
          </el-table-column>
          <el-table-column label="漏洞分布" width="180">
            <template #default="{ row }">
              <div class="flex items-center gap-1.5 font-mono text-[11px]">
                <span class="rounded bg-rose-500/10 px-1.5 py-0.5 text-rose-300">C {{ row.vulnerability_counts?.critical || 0 }}</span>
                <span class="rounded bg-orange-500/10 px-1.5 py-0.5 text-orange-300">H {{ row.vulnerability_counts?.high || 0 }}</span>
                <span class="rounded bg-amber-500/10 px-1.5 py-0.5 text-amber-300">M {{ row.vulnerability_counts?.medium || 0 }}</span>
                <span class="rounded bg-emerald-500/10 px-1.5 py-0.5 text-emerald-300">V {{ row.vulnerability_counts?.verified || 0 }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column label="评分 / 风险" width="130">
            <template #default="{ row }">
              <div v-if="row.latest_task?.security_score !== null && row.latest_task?.security_score !== undefined" class="flex items-center gap-2">
                <span class="font-mono text-sm text-slate-200">{{ row.latest_task.security_score }}</span>
                <span :class="['tag-pill border', riskColor(row.latest_task.risk_level)]">
                  {{ riskLabel(row.latest_task.risk_level) }}
                </span>
              </div>
              <span v-else class="text-xs text-slate-600">—</span>
            </template>
          </el-table-column>
          <el-table-column label="最新评估" width="160">
            <template #default="{ row }">
              <div class="text-[11px] text-slate-400">{{ formatTime(row.latest_task?.started_at || row.latest_task?.created_at) }}</div>
              <div class="text-[10px] text-slate-600">{{ stageText(row.latest_task?.current_stage) }}</div>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="170" fixed="right">
            <template #default="{ row }">
              <div class="flex gap-1">
                <el-button
                  size="small"
                  type="primary"
                  link
                  :disabled="!row.latest_task"
                  @click="openWorkbench(row.latest_task?.id)"
                >
                  工作台
                </el-button>
                <el-button
                  size="small"
                  link
                  :disabled="row.latest_task?.status !== 'completed'"
                  @click="openReport(row.latest_task?.id)"
                >
                  报告
                </el-button>
              </div>
            </template>
          </el-table-column>
        </el-table>
        <div class="flex items-center justify-between border-t border-slate-800/60 px-4 py-3">
          <span class="text-[11px] text-slate-500">共 {{ projectTotal }} 个项目</span>
          <el-pagination
            v-model:current-page="filters.page"
            :page-size="filters.size"
            :total="projectTotal"
            layout="prev, pager, next"
            small
            @current-change="loadProjects"
          />
        </div>
      </section>
    </div>

    <el-dialog v-model="dialogVisible" title="新建安全评估项目" width="560px" destroy-on-close>
      <el-form label-position="top">
        <el-form-item label="项目名称" required>
          <el-input v-model="createForm.name" placeholder="例如 电商后台管理系统" />
        </el-form-item>
        <el-form-item label="源码来源">
          <el-radio-group v-model="createForm.source_type" class="w-full">
            <el-radio-button value="git">Git 仓库</el-radio-button>
            <el-radio-button value="archive">上传压缩包</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item v-if="createForm.source_type === 'git'" label="Git 地址" required>
          <el-input v-model="createForm.git_url" placeholder="https://example.com/team/repo.git" />
        </el-form-item>
        <el-form-item v-else label="源码压缩包（.zip / .tar.gz，≤500MB）" required>
          <el-upload
            drag
            :auto-upload="false"
            :limit="1"
            :on-change="onFileChange"
            :on-remove="() => (createForm.file = null)"
            class="w-full"
          >
            <el-icon class="el-icon--upload"><UploadFilled /></el-icon>
            <div class="el-upload__text">拖拽文件到此处，或 <em>点击选择</em></div>
            <template #tip>
              <div class="el-upload__tip">解压前会校验 Zip Slip 与解压体积，超过 500MB 将拒绝</div>
            </template>
          </el-upload>
        </el-form-item>
      </el-form>
      <div class="rounded-lg border border-cyan-500/20 bg-cyan-500/5 px-3 py-2 text-[11px] leading-5 text-cyan-200/70">
        提交后立即进入评估队列：环境侦察 → 源码审计 → 沙箱动态验证 → 攻击链推演 → 报告生成。
      </div>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="creating" @click="submitCreate">启动评估</el-button>
      </template>
    </el-dialog>
  </AppLayout>
</template>

<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import * as echarts from 'echarts'
import { ElMessage, type UploadFile } from 'element-plus'
import {
  CircleCheck,
  DataAnalysis,
  Folder,
  Plus,
  Refresh,
  UploadFilled,
  Warning,
} from '@element-plus/icons-vue'
import AppLayout from '@/layouts/AppLayout.vue'
import StatCard from '@/components/StatCard.vue'
import { api } from '@/api'
import type { DashboardStats, Project } from '@/api/types'
import { useAuthStore } from '@/stores/authStore'
import { formatTime, riskColor, riskLabel, stageText, statusText } from '@/utils/format'

const router = useRouter()
const auth = useAuthStore()
const loading = ref(false)
const creating = ref(false)
const dialogVisible = ref(false)
const stats = ref<DashboardStats>({
  project_count: 0,
  task_count: 0,
  running_tasks: 0,
  vulnerability_count: 0,
  verified_count: 0,
  verified_ratio: 0,
  high_risk_count: 0,
  severity_distribution: {},
  category_distribution: {},
  category_severity: {},
  risk_distribution: {},
  recent_tasks: [],
})
const projects = ref<Project[]>([])
const projectTotal = ref(0)
const filters = reactive({ page: 1, size: 10, keyword: '', status: '' })
const createForm = reactive<{
  name: string
  source_type: 'git' | 'archive'
  git_url: string
  file: File | null
}>({ name: '', source_type: 'git', git_url: '', file: null })

const riskChart = ref<HTMLElement | null>(null)
const severityChart = ref<HTMLElement | null>(null)
let riskInstance: echarts.ECharts | null = null
let severityInstance: echarts.ECharts | null = null
let timer: number | null = null

async function loadStats() {
  stats.value = await api.dashboard()
  await nextTick()
  renderCharts()
}

async function loadProjects() {
  const data = await api.listProjects({
    page: filters.page,
    size: filters.size,
    keyword: filters.keyword,
    status: filters.status,
  })
  projects.value = data.items
  projectTotal.value = data.total
}

async function reload() {
  loading.value = true
  try {
    await Promise.all([loadStats(), loadProjects()])
  } catch (error: any) {
    ElMessage.error(error?.message || '加载失败')
  } finally {
    loading.value = false
  }
}

function renderCharts() {
  if (riskChart.value) {
    riskInstance = riskInstance || echarts.init(riskChart.value)
    const dist = stats.value.risk_distribution || {}
    const data = [
      { name: '极高危', value: dist.critical || 0, itemStyle: { color: '#f43f5e' } },
      { name: '高危', value: dist.high || 0, itemStyle: { color: '#fb923c' } },
      { name: '中危', value: dist.medium || 0, itemStyle: { color: '#fbbf24' } },
      { name: '安全', value: dist.safe || 0, itemStyle: { color: '#34d399' } },
      { name: '未评估', value: dist.unknown || 0, itemStyle: { color: '#475569' } },
    ].filter((item) => item.value > 0)
    riskInstance.setOption({
      tooltip: { trigger: 'item', backgroundColor: '#0f172a', borderColor: '#1e293b', textStyle: { color: '#e2e8f0' } },
      legend: { bottom: 0, textStyle: { color: '#94a3b8', fontSize: 11 } },
      series: [
        {
          type: 'pie',
          radius: ['48%', '72%'],
          center: ['50%', '45%'],
          avoidLabelOverlap: true,
          itemStyle: { borderColor: '#070b14', borderWidth: 3 },
          label: { show: true, color: '#cbd5e1', fontSize: 11, formatter: '{b}\n{c}' },
          data: data.length ? data : [{ name: '暂无数据', value: 1, itemStyle: { color: '#1e293b' } }],
        },
      ],
    })
  }
  if (severityChart.value) {
    severityInstance = severityInstance || echarts.init(severityChart.value)
    const severity = stats.value.severity_distribution || {}
    const categories = Object.keys(stats.value.category_distribution || {})
    severityInstance.setOption({
      tooltip: { trigger: 'axis', backgroundColor: '#0f172a', borderColor: '#1e293b', textStyle: { color: '#e2e8f0' } },
      grid: { left: 40, right: 16, top: 24, bottom: 40 },
      xAxis: {
        type: 'category',
        data: categories.length ? categories : ['暂无'],
        axisLabel: { color: '#94a3b8', fontSize: 10 },
        axisLine: { lineStyle: { color: '#1e293b' } },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        axisLabel: { color: '#94a3b8', fontSize: 10 },
        splitLine: { lineStyle: { color: 'rgba(51,65,85,0.35)' } },
      },
      series: [
        {
          name: '极高危',
          type: 'bar',
          stack: 'total',
          barWidth: 22,
          itemStyle: { color: '#f43f5e' },
          data: categories.map((c) => countByCategory(c, 'critical')),
        },
        {
          name: '高危',
          type: 'bar',
          stack: 'total',
          itemStyle: { color: '#fb923c' },
          data: categories.map((c) => countByCategory(c, 'high')),
        },
        {
          name: '中危',
          type: 'bar',
          stack: 'total',
          itemStyle: { color: '#fbbf24' },
          data: categories.map((c) => countByCategory(c, 'medium')),
        },
        {
          name: '低危',
          type: 'bar',
          stack: 'total',
          itemStyle: { color: '#38bdf8' },
          data: categories.map((c) => countByCategory(c, 'low')),
        },
      ],
      legend: { bottom: 0, textStyle: { color: '#94a3b8', fontSize: 10 } },
    })
  }
}

function countByCategory(category: string, severity: string): number {
  return stats.value.category_severity?.[category]?.[severity] || 0
}

function onFileChange(file: UploadFile) {
  createForm.file = file.raw || null
}

async function submitCreate() {
  if (!createForm.name.trim()) {
    ElMessage.warning('请填写项目名称')
    return
  }
  if (createForm.source_type === 'git' && !createForm.git_url.trim()) {
    ElMessage.warning('请填写 Git 地址')
    return
  }
  if (createForm.source_type === 'archive' && !createForm.file) {
    ElMessage.warning('请选择源码压缩包')
    return
  }
  creating.value = true
  try {
    const result = await api.createProject({
      name: createForm.name.trim(),
      source_type: createForm.source_type,
      git_url: createForm.git_url.trim(),
      file: createForm.file || undefined,
    })
    ElMessage.success('评估任务已启动')
    dialogVisible.value = false
    router.push({ name: 'workbench', params: { taskId: result.task_id } })
  } catch (error: any) {
    ElMessage.error(error?.message || '创建失败')
  } finally {
    creating.value = false
  }
}

function openWorkbench(taskId?: string) {
  if (taskId) router.push({ name: 'workbench', params: { taskId } })
}
function openReport(taskId?: string) {
  if (taskId) router.push({ name: 'report', params: { taskId } })
}

onMounted(async () => {
  await reload()
  timer = window.setInterval(async () => {
    if (document.hidden) return
    try {
      await Promise.all([loadStats(), loadProjects()])
    } catch {
      /* 静默 */
    }
  }, 5000)
  window.addEventListener('resize', handleResize)
})
onBeforeUnmount(() => {
  if (timer !== null) window.clearInterval(timer)
  window.removeEventListener('resize', handleResize)
  riskInstance?.dispose()
  severityInstance?.dispose()
})
function handleResize() {
  riskInstance?.resize()
  severityInstance?.resize()
}
</script>
