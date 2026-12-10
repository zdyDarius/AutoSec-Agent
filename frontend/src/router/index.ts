import { createRouter, createWebHistory } from 'vue-router'
import { useAuthStore } from '@/stores/authStore'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: '/login',
      name: 'login',
      component: () => import('@/views/LoginView.vue'),
      meta: { public: true, title: '登录' },
    },
    {
      path: '/',
      name: 'dashboard',
      component: () => import('@/views/DashboardView.vue'),
      meta: { title: '项目概览大盘' },
    },
    {
      path: '/tasks/:taskId',
      name: 'workbench',
      component: () => import('@/views/WorkbenchView.vue'),
      meta: { title: '安全评估工作台' },
    },
    {
      path: '/reports',
      name: 'reports',
      component: () => import('@/views/ReportListView.vue'),
      meta: { title: '安全报告中心' },
    },
    {
      path: '/tasks/:taskId/report',
      name: 'report',
      component: () => import('@/views/ReportCenterView.vue'),
      meta: { title: '安全报告中心' },
    },
    {
      path: '/settings',
      name: 'settings',
      component: () => import('@/views/SandboxSettingsView.vue'),
      meta: { title: '沙箱与环境配置', roles: ['admin'] },
    },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})

router.beforeEach((to) => {
  const auth = useAuthStore()
  if (to.meta.public) {
    if (auth.isAuthenticated && to.name === 'login') return { name: 'dashboard' }
    return true
  }
  if (!auth.isAuthenticated) {
    return { name: 'login', query: { redirect: to.fullPath } }
  }
  const roles = to.meta.roles as string[] | undefined
  if (roles && auth.role && !roles.includes(auth.role)) {
    return { name: 'dashboard' }
  }
  document.title = `${to.meta.title ?? 'AutoSec-Agent'} · AutoSec-Agent`
  return true
})

export default router
