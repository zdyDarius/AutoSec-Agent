<template>
  <AppLayout>
    <div class="mx-auto max-w-[1200px] space-y-5">
      <section class="flex items-center justify-between">
        <div>
          <h1 class="text-lg font-semibold text-slate-100">沙箱与环境配置</h1>
          <p class="mt-1 text-[11px] text-slate-500">仅系统管理员可见 · 镜像、超时、并发与 LLM 推理参数</p>
        </div>
        <div class="flex gap-2">
          <el-button :icon="Refresh" :loading="loading" @click="load">重新读取</el-button>
          <el-button type="primary" :icon="Select" :loading="saving" @click="save">保存配置</el-button>
        </div>
      </section>

      <section class="grid gap-4 md:grid-cols-3">
        <div class="panel p-4">
          <div class="text-[11px] uppercase tracking-[0.18em] text-slate-500">Deployment Namespace</div>
          <div class="mt-2 font-mono text-lg text-cyan-300">autosec</div>
          <div class="mt-1 text-[11px] text-slate-500">与 dataAgent 的 local 隔离，避免容器/卷被误回收</div>
        </div>
        <div class="panel p-4">
          <div class="text-[11px] uppercase tracking-[0.18em] text-slate-500">Sandbox Isolation</div>
          <div class="mt-2 font-mono text-lg text-slate-100">Docker / gVisor</div>
          <div class="mt-1 text-[11px] text-slate-500">cap_drop ALL · no-new-privileges · 2G / 2C / 256 PID</div>
        </div>
        <div class="panel p-4">
          <div class="text-[11px] uppercase tracking-[0.18em] text-slate-500">Runtime Mode</div>
          <div class="mt-2 font-mono text-lg text-slate-100">{{ health?.execution_mode || '-' }}</div>
          <div class="mt-1 text-[11px] text-slate-500">LLM {{ health?.llm ? '已配置' : '离线规则引擎' }}</div>
        </div>
      </section>

      <section v-if="config" class="grid gap-4 lg:grid-cols-2">
        <div class="panel p-5">
          <div class="mb-4 flex items-center gap-2 text-sm font-medium text-slate-200">
            <el-icon class="text-cyan-300"><Box /></el-icon> 沙箱镜像映射
          </div>
          <div class="space-y-3">
            <div v-for="(image, key) in config.sandbox_images" :key="key" class="flex items-center gap-3">
              <span class="w-20 shrink-0 font-mono text-xs text-slate-400">{{ key }}</span>
              <el-input v-model="config.sandbox_images[key]" size="small" class="font-mono" />
            </div>
          </div>
          <div class="mt-4 rounded-lg border border-slate-800 bg-slate-900/40 p-3 text-[11px] leading-5 text-slate-500">
            镜像由 Docker 宿主机预拉取；Worker 通过 `/var/run/docker.sock` 创建一次性任务容器。
          </div>
        </div>

        <div class="panel p-5">
          <div class="mb-4 flex items-center gap-2 text-sm font-medium text-slate-200">
            <el-icon class="text-cyan-300"><Timer /></el-icon> 资源与超时
          </div>
          <el-form label-position="top">
            <el-form-item label="单任务超时（秒）">
              <el-input-number v-model="config.task_timeout_sec" :min="30" :max="86400" :step="60" class="!w-full" />
            </el-form-item>
            <el-form-item label="最大并发任务数">
              <el-input-number v-model="config.max_concurrent_tasks" :min="1" :max="32" class="!w-full" />
            </el-form-item>
            <div class="rounded-lg border border-amber-500/20 bg-amber-500/5 p-3 text-[11px] leading-5 text-amber-200/80">
              并发上调前请确认宿主机内存与 `MAX_RUNNING_CONTAINERS`（默认 8）仍有余量。
            </div>
          </el-form>
        </div>

        <div class="panel p-5 lg:col-span-2">
          <div class="mb-4 flex items-center gap-2 text-sm font-medium text-slate-200">
            <el-icon class="text-cyan-300"><Cpu /></el-icon> LLM 推理参数
          </div>
          <div class="grid gap-4 md:grid-cols-3">
            <el-form-item label="Base URL">
              <el-input v-model="llm.base_url" placeholder="https://.../v1" />
            </el-form-item>
            <el-form-item label="模型名称">
              <el-input v-model="llm.model" placeholder="deepseek-v4.1-flash-1017" />
            </el-form-item>
            <el-form-item label="API Key">
              <el-input
                :model-value="llm.api_key_configured ? '已通过环境变量注入' : '未配置（离线规则引擎）'"
                readonly
              >
                <template #append>
                  <span :class="llm.api_key_configured ? 'text-emerald-300' : 'text-amber-300'">
                    {{ llm.api_key_configured ? 'OK' : 'OFFLINE' }}
                  </span>
                </template>
              </el-input>
            </el-form-item>
          </div>
          <div class="rounded-lg border border-slate-800 bg-slate-900/40 p-3 text-[11px] leading-5 text-slate-500">
            API Key 只能通过 `AUTOSEC_LLM_API_KEY` 环境变量注入，避免密钥进入数据库与前端缓存。
            未配置时系统自动使用规则引擎完成审计与修复模板，流程不中断。
          </div>
        </div>
      </section>
      <el-skeleton v-else :rows="8" animated />
    </div>
  </AppLayout>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { Box, Cpu, Refresh, Select, Timer } from '@element-plus/icons-vue'
import AppLayout from '@/layouts/AppLayout.vue'
import client from '@/api/client'
import { api } from '@/api'
import type { SystemConfig } from '@/api/types'

const loading = ref(false)
const saving = ref(false)
const config = ref<SystemConfig | null>(null)
const health = ref<Record<string, any> | null>(null)
const llm = reactive({ base_url: '', model: '', api_key_configured: false })

async function load() {
  loading.value = true
  try {
    config.value = await api.systemConfig()
    const provider = (config.value.llm_provider_config || {}) as Record<string, any>
    llm.base_url = provider.base_url || ''
    llm.model = provider.model || ''
    llm.api_key_configured = Boolean(provider.api_key_configured)
    health.value = (await client.get('/health')).data
  } catch (error: any) {
    ElMessage.error(error?.message || '读取配置失败')
  } finally {
    loading.value = false
  }
}

async function save() {
  if (!config.value) return
  saving.value = true
  try {
    config.value = await api.updateSystemConfig({
      sandbox_images: config.value.sandbox_images,
      task_timeout_sec: config.value.task_timeout_sec,
      max_concurrent_tasks: config.value.max_concurrent_tasks,
      llm_provider_config: {
        ...(config.value.llm_provider_config || {}),
        base_url: llm.base_url,
        model: llm.model,
        api_key_configured: llm.api_key_configured,
      },
    })
    ElMessage.success('配置已保存')
  } catch (error: any) {
    ElMessage.error(error?.message || '保存失败')
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>
