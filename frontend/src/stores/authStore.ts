import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import { api } from '@/api'
import type { Role, User } from '@/api/types'

const TOKEN_KEY = 'autosec_token'
const USER_KEY = 'autosec_user'

function readUser(): User | null {
  try {
    const raw = localStorage.getItem(USER_KEY)
    return raw ? (JSON.parse(raw) as User) : null
  } catch {
    return null
  }
}

export const useAuthStore = defineStore('auth', () => {
  const token = ref<string | null>(localStorage.getItem(TOKEN_KEY))
  const user = ref<User | null>(readUser())

  const isAuthenticated = computed(() => Boolean(token.value))
  const role = computed<Role | null>(() => user.value?.role ?? null)
  const isAdmin = computed(() => role.value === 'admin')
  const canCreate = computed(() => role.value === 'admin' || role.value === 'security_engineer')
  const canExport = computed(() => Boolean(role.value))

  const roleLabel = computed(() => {
    const labels: Record<Role, string> = {
      admin: '系统管理员',
      security_engineer: '安全工程师',
      developer: '研发人员',
    }
    return role.value ? labels[role.value] : ''
  })

  function setSession(nextToken: string, nextUser: User) {
    token.value = nextToken
    user.value = nextUser
    localStorage.setItem(TOKEN_KEY, nextToken)
    localStorage.setItem(USER_KEY, JSON.stringify(nextUser))
  }

  async function login(username: string, password: string) {
    const data = await api.login(username, password)
    setSession(data.access_token, data.user)
    return data.user
  }

  async function refreshMe() {
    if (!token.value) return null
    try {
      const me = await api.me()
      user.value = me
      localStorage.setItem(USER_KEY, JSON.stringify(me))
      return me
    } catch {
      logout()
      return null
    }
  }

  function logout() {
    token.value = null
    user.value = null
    localStorage.removeItem(TOKEN_KEY)
    localStorage.removeItem(USER_KEY)
  }

  return {
    token,
    user,
    isAuthenticated,
    role,
    roleLabel,
    isAdmin,
    canCreate,
    canExport,
    login,
    logout,
    refreshMe,
  }
})
