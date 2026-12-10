<template>
  <div class="relative flex min-h-screen items-center justify-center overflow-hidden px-6">
    <div class="pointer-events-none absolute inset-0 opacity-40" aria-hidden="true">
      <div class="absolute inset-0 bg-[linear-gradient(rgba(34,211,238,0.055)_1px,transparent_1px),linear-gradient(90deg,rgba(34,211,238,0.055)_1px,transparent_1px)] bg-[size:44px_44px]"></div>
      <div class="absolute -left-40 top-10 h-[520px] w-[520px] rounded-full bg-cyan-500/10 blur-3xl"></div>
      <div class="absolute -right-32 bottom-0 h-[460px] w-[460px] rounded-full bg-blue-700/15 blur-3xl"></div>
    </div>

    <div class="relative grid w-full max-w-5xl items-center gap-14 lg:grid-cols-[1.15fr_0.85fr]">
      <section class="hidden lg:block">
        <div class="mb-7 flex items-center gap-4">
          <img src="/shield.svg" alt="AutoSec" class="h-14 w-14 drop-shadow-[0_0_18px_rgba(34,211,238,0.45)]" />
          <div>
            <h1 class="font-mono text-3xl font-semibold tracking-tight text-slate-50">AutoSec-Agent</h1>
            <p class="mt-1 text-xs uppercase tracking-[0.3em] text-cyan-400/80">Automated Security Assessment</p>
          </div>
        </div>
        <h2 class="max-w-xl text-3xl font-semibold leading-snug text-slate-100">
          从源码到可复现证据，<br />
          <span class="text-cyan-300">多智能体</span>完成端到端安全评估。
        </h2>
        <p class="mt-5 max-w-lg text-sm leading-7 text-slate-400">
          环境侦察 · 静态污点追踪 · 沙箱内无害 PoC 验证 · 攻击链推演 · AI 修复补丁与合规报告。
          所有高危操作均被隔离在一次性容器中，证据链完整可回溯。
        </p>
        <div class="mt-9 grid max-w-md grid-cols-3 gap-3">
          <div v-for="item in highlights" :key="item.label" class="panel px-3 py-3">
            <div class="font-mono text-lg text-cyan-300">{{ item.value }}</div>
            <div class="mt-1 text-[11px] text-slate-500">{{ item.label }}</div>
          </div>
        </div>
      </section>

      <section class="panel w-full p-8 shadow-glow">
        <div class="mb-7 lg:hidden">
          <div class="flex items-center gap-3">
            <img src="/shield.svg" class="h-10 w-10" alt="AutoSec" />
            <span class="font-mono text-xl font-semibold text-slate-100">AutoSec-Agent</span>
          </div>
        </div>
        <div class="mb-1 text-[11px] uppercase tracking-[0.28em] text-cyan-400/70">Console Access</div>
        <h2 class="text-2xl font-semibold text-slate-100">登录安全评估控制台</h2>
        <p class="mt-2 text-xs text-slate-500">使用分配的角色账号进入对应权限的工作台</p>

        <el-form ref="formRef" :model="form" :rules="rules" label-position="top" class="mt-7" @submit.prevent="submit">
          <el-form-item label="用户名" prop="username">
            <el-input v-model="form.username" size="large" placeholder="例如 engineer" :prefix-icon="User" autocomplete="username" />
          </el-form-item>
          <el-form-item label="密码" prop="password">
            <el-input
              v-model="form.password"
              size="large"
              type="password"
              show-password
              placeholder="请输入密码"
              :prefix-icon="Lock"
              autocomplete="current-password"
              @keyup.enter="submit"
            />
          </el-form-item>
          <el-button type="primary" size="large" class="mt-2 w-full !font-medium" :loading="loading" @click="submit">
            进入控制台
          </el-button>
        </el-form>

        <div class="mt-6 rounded-lg border border-slate-700/50 bg-slate-900/40 p-3 text-[11px] leading-6 text-slate-500">
          <div class="mb-1 text-slate-400">演示账号</div>
          <div class="flex flex-wrap gap-x-4 gap-y-1 font-mono">
            <span>engineer / engineer123</span>
            <span>developer / dev123</span>
            <span>admin / admin123</span>
          </div>
        </div>
      </section>
    </div>
  </div>
</template>

<script setup lang="ts">
import { reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, type FormInstance, type FormRules } from 'element-plus'
import { User, Lock } from '@element-plus/icons-vue'
import { useAuthStore } from '@/stores/authStore'

const auth = useAuthStore()
const router = useRouter()
const route = useRoute()
const formRef = ref<FormInstance>()
const loading = ref(false)
const form = reactive({ username: 'engineer', password: 'engineer123' })
const rules: FormRules = {
  username: [{ required: true, message: '请输入用户名', trigger: 'blur' }],
  password: [{ required: true, message: '请输入密码', trigger: 'blur' }],
}
const highlights = [
  { value: '4', label: '专业 Agent' },
  { value: '5', label: '评估阶段' },
  { value: '0', label: '外连行为' },
]

async function submit() {
  if (!formRef.value) return
  await formRef.value.validate(async (valid) => {
    if (!valid) return
    loading.value = true
    try {
      await auth.login(form.username, form.password)
      ElMessage.success('登录成功')
      const redirect = route.query.redirect as string | undefined
      router.push(redirect || { name: 'dashboard' })
    } catch (error: any) {
      ElMessage.error(error?.message || '登录失败')
    } finally {
      loading.value = false
    }
  })
}
</script>
