import type { Severity, Stage, TaskStatus, VerifyStatus } from '@/api/types'

export const severityMeta: Record<Severity, { label: string; color: string; bg: string; border: string }> = {
  critical: { label: '极高危', color: 'text-rose-300', bg: 'bg-rose-500/10', border: 'border-rose-500/30' },
  high: { label: '高危', color: 'text-orange-300', bg: 'bg-orange-500/10', border: 'border-orange-500/30' },
  medium: { label: '中危', color: 'text-amber-300', bg: 'bg-amber-500/10', border: 'border-amber-500/30' },
  low: { label: '低危', color: 'text-sky-300', bg: 'bg-sky-500/10', border: 'border-sky-500/30' },
}

export const statusMeta: Record<TaskStatus, { label: string; color: string }> = {
  created: { label: '已创建', color: 'text-slate-300' },
  running: { label: '评估中', color: 'text-cyan-300' },
  completed: { label: '已完成', color: 'text-emerald-300' },
  failed: { label: '执行失败', color: 'text-rose-300' },
  stopped: { label: '已停止', color: 'text-amber-300' },
}

export const stageMeta: Record<Stage, { label: string; agent: string }> = {
  recon: { label: '环境侦察', agent: 'ReconAgent' },
  code_audit: { label: '源码审计', agent: 'CodeAuditAgent' },
  poc_verify: { label: '动态验证', agent: 'PoCVerifyAgent' },
  exploit_chain: { label: '路径推演', agent: 'ExploitPatchAgent' },
  report_gen: { label: '报告生成', agent: 'ReportAgent' },
}

export function statusText(status?: string | null): string {
  return statusMeta[status as TaskStatus]?.label ?? '未评估'
}

export function stageText(stage?: string | null): string {
  return stageMeta[stage as Stage]?.label ?? '—'
}

export const STAGE_ORDER: Stage[] = ['recon', 'code_audit', 'poc_verify', 'exploit_chain', 'report_gen']

export function severityLabel(severity: string): string {
  return severityMeta[severity as Severity]?.label ?? severity
}

export function verifyLabel(status: VerifyStatus | string): string {
  return status === 'Verified' ? '已验证' : '疑似'
}

export function riskLabel(level?: string | null): string {
  const map: Record<string, string> = {
    critical: '极高危',
    high: '高危',
    medium: '中危',
    safe: '安全',
  }
  return level ? map[level] ?? level : '-'
}

export function riskColor(level?: string | null): string {
  const map: Record<string, string> = {
    critical: 'text-rose-300 border-rose-500/30 bg-rose-500/10',
    high: 'text-orange-300 border-orange-500/30 bg-orange-500/10',
    medium: 'text-amber-300 border-amber-500/30 bg-amber-500/10',
    safe: 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10',
  }
  return level ? map[level] ?? 'text-slate-300 border-slate-600 bg-slate-800/40' : 'text-slate-300 border-slate-600 bg-slate-800/40'
}

export function formatTime(value?: string | null): string {
  if (!value) return '-'
  let normalized = String(value)
  // SQLite 返回的 datetime 不带时区，按 UTC 解释（后端统一存 UTC）
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(normalized)) {
    normalized += 'Z'
  }
  const date = new Date(normalized)
  if (Number.isNaN(date.getTime())) return String(value)
  return date.toLocaleString('zh-CN', { hour12: false })
}

export function formatDuration(ms?: number): string {
  if (!ms || ms < 0) return '0s'
  if (ms < 1000) return `${ms}ms`
  const seconds = ms / 1000
  if (seconds < 60) return `${seconds.toFixed(1)}s`
  const minutes = Math.floor(seconds / 60)
  return `${minutes}m ${Math.round(seconds % 60)}s`
}

export function categoryLabel(category: string): string {
  const map: Record<string, string> = {
    SQLi: 'SQL 注入',
    RCE: '远程代码执行',
    IDOR: '越权访问',
    FileUpload: '任意文件上传',
    Deserialization: '不安全反序列化',
    SecretLeak: '敏感信息泄露',
    PathTraversal: '路径遍历',
  }
  return map[category] ?? category
}

export function lanuageFromPath(path: string): string {
  const ext = path.split('.').pop()?.toLowerCase() ?? ''
  const map: Record<string, string> = {
    java: 'java',
    js: 'javascript',
    jsx: 'javascript',
    ts: 'typescript',
    tsx: 'typescript',
    vue: 'html',
    py: 'python',
    go: 'go',
    xml: 'xml',
    json: 'json',
    yml: 'yaml',
    yaml: 'yaml',
    sql: 'sql',
    properties: 'ini',
  }
  return map[ext] ?? 'plaintext'
}

/**
 * 把 Unified Diff 应用到原文，供 Monaco DiffEditor 展示修复后完整代码。
 */
export function applyUnifiedDiff(original: string, diff: string): string {
  const originalLines = original.split('\n')
  const result: string[] = []
  let cursor = 0
  const lines = diff.split('\n')
  let index = 0
  while (index < lines.length) {
    const line = lines[index]
    const header = line.match(/^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@/)
    if (!header) {
      index += 1
      continue
    }
    const oldStart = Math.max(0, Number(header[1]) - 1)
    while (cursor < oldStart && cursor < originalLines.length) {
      result.push(originalLines[cursor])
      cursor += 1
    }
    index += 1
    while (index < lines.length && !lines[index].startsWith('@@')) {
      const diffLine = lines[index]
      if (diffLine.startsWith('+') && !diffLine.startsWith('+++')) {
        result.push(diffLine.slice(1))
      } else if (diffLine.startsWith('-') && !diffLine.startsWith('---')) {
        cursor += 1
      } else if (diffLine.startsWith(' ')) {
        result.push(originalLines[cursor] ?? '')
        cursor += 1
      } else if (diffLine === '') {
        // 空行可能是 hunk 分隔，忽略
      }
      index += 1
    }
  }
  while (cursor < originalLines.length) {
    result.push(originalLines[cursor])
    cursor += 1
  }
  return result.join('\n')
}
