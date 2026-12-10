import client from './client'
import type {
  AttackChain,
  DashboardStats,
  LoginResponse,
  Project,
  ReportResponse,
  SystemConfig,
  TaskDetail,
  User,
  Vulnerability,
} from './types'

export const api = {
  login(username: string, password: string) {
    return client.post<LoginResponse>('/auth/login', { username, password }).then((r) => r.data)
  },
  me() {
    return client.get<User>('/auth/me').then((r) => r.data)
  },
  dashboard() {
    return client.get<DashboardStats>('/dashboard/stats').then((r) => r.data)
  },
  listProjects(params: { page?: number; size?: number; status?: string; keyword?: string } = {}) {
    return client
      .get<{ items: Project[]; total: number; page: number; size: number }>('/projects', { params })
      .then((r) => r.data)
  },
  createProject(payload: { name: string; source_type: 'git' | 'archive'; git_url?: string; file?: File }) {
    const form = new FormData()
    form.append('name', payload.name)
    form.append('source_type', payload.source_type)
    if (payload.git_url) form.append('git_url', payload.git_url)
    if (payload.file) form.append('file', payload.file)
    return client.post<{ project_id: string; task_id: string; status: string; message: string }>('/projects', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
    }).then((r) => r.data)
  },
  taskDetail(taskId: string) {
    return client.get<TaskDetail>(`/tasks/${taskId}`).then((r) => r.data)
  },
  stopTask(taskId: string) {
    return client.post(`/tasks/${taskId}/stop`).then((r) => r.data)
  },
  vulnerabilities(taskId: string, params: { verify_status?: string; severity?: string; category?: string } = {}) {
    return client.get<Vulnerability[]>(`/tasks/${taskId}/vulnerabilities`, { params }).then((r) => r.data)
  },
  attackChains(taskId: string) {
    return client.get<AttackChain[]>(`/tasks/${taskId}/attack-chains`).then((r) => r.data)
  },
  projectFile(projectId: string, path: string) {
    return client.get<{ path: string; content: string; language: string }>(`/projects/${projectId}/file`, {
      params: { path },
    }).then((r) => r.data)
  },
  report(taskId: string) {
    return client.get<ReportResponse>(`/tasks/${taskId}/report`).then((r) => r.data)
  },
  exportReport(taskId: string, format: 'pdf' | 'html' | 'md') {
    return client
      .get(`/tasks/${taskId}/report/export`, { params: { format }, responseType: 'blob' })
      .then((r) => r.data as Blob)
  },
  systemConfig() {
    return client.get<SystemConfig>('/system/configs').then((r) => r.data)
  },
  updateSystemConfig(payload: Partial<SystemConfig>) {
    return client.put<SystemConfig>('/system/configs', payload).then((r) => r.data)
  },
}
