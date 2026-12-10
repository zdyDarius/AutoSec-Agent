<template>
  <div class="flex min-h-screen">
    <aside class="fixed inset-y-0 left-0 z-20 flex w-[228px] flex-col border-r border-cyan-500/10 bg-ink-950/80 backdrop-blur-xl">
      <div class="flex items-center gap-3 px-5 py-5">
        <img src="/shield.svg" alt="AutoSec" class="h-9 w-9" />
        <div>
          <div class="font-mono text-[15px] font-semibold tracking-wide text-slate-100">AutoSec-Agent</div>
          <div class="text-[10px] uppercase tracking-[0.22em] text-cyan-400/70">Security Assessment</div>
        </div>
      </div>

      <nav class="mt-2 flex-1 space-y-1 px-3">
        <RouterLink
          v-for="item in navItems"
          :key="item.name"
          :to="item.to"
          class="group flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm text-slate-400 transition hover:bg-cyan-500/10 hover:text-cyan-200"
          active-class="!bg-cyan-500/12 !text-cyan-200 shadow-glow"
        >
          <el-icon :size="17"><component :is="item.icon" /></el-icon>
          <span>{{ item.label }}</span>
        </RouterLink>
      </nav>

      <div class="border-t border-slate-800/60 p-4">
        <div class="mb-3 flex items-center gap-3">
          <div class="flex h-9 w-9 items-center justify-center rounded-full bg-gradient-to-br from-cyan-400/30 to-blue-600/30 font-mono text-sm text-cyan-200">
            {{ auth.user?.username?.slice(0, 1).toUpperCase() }}
          </div>
          <div class="min-w-0">
            <div class="truncate text-sm text-slate-200">{{ auth.user?.username }}</div>
            <div class="text-[11px] text-cyan-400/70">{{ auth.roleLabel }}</div>
          </div>
        </div>
        <button
          class="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700/70 py-2 text-xs text-slate-400 transition hover:border-rose-400/40 hover:text-rose-300"
          @click="logout"
        >
          <el-icon><SwitchButton /></el-icon> 退出登录
        </button>
      </div>
    </aside>

    <div class="ml-[228px] flex min-h-screen w-full flex-col">
      <header class="sticky top-0 z-10 flex h-16 items-center justify-between border-b border-slate-800/60 bg-ink-950/70 px-6 backdrop-blur-xl">
        <div>
          <div class="text-sm font-medium text-slate-200">{{ currentTitle }}</div>
          <div class="text-[11px] text-slate-500">多智能体协同 · 容器化沙箱 · 无损 PoC 验证</div>
        </div>
        <div class="flex items-center gap-3">
          <span class="tag-pill border border-emerald-400/30 bg-emerald-400/10 text-emerald-300">
            <span class="mr-1.5 inline-block h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400"></span>
            系统在线
          </span>
          <el-tooltip content="所有动态验证均在隔离沙箱中执行" placement="bottom">
            <span class="tag-pill border border-cyan-400/20 bg-cyan-400/5 text-cyan-300">SAFE SANDBOX</span>
          </el-tooltip>
        </div>
      </header>
      <main class="min-h-0 flex-1 p-6">
        <slot />
      </main>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Odometer, Monitor, Document, Setting, SwitchButton } from '@element-plus/icons-vue'
import { useAuthStore } from '@/stores/authStore'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

const navItems = computed(() => {
  const items = [
    { name: 'dashboard', label: '项目概览大盘', to: '/', icon: Odometer },
    { name: 'reports', label: '安全报告中心', to: '/reports', icon: Document },
    { name: 'settings', label: '沙箱与环境配置', to: '/settings', icon: Setting },
  ]
  return auth.isAdmin ? items : items.filter((item) => item.name !== 'settings')
})

const currentTitle = computed(() => (route.meta.title as string) || 'AutoSec-Agent')

function logout() {
  auth.logout()
  router.push({ name: 'login' })
}
</script>
