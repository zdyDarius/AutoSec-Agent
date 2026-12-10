export type Role = 'security_engineer' | 'developer' | 'admin'

export interface User {
  id: string
  username: string
  role: Role
  created_at?: string
}

export interface LoginResponse {
  access_token: string
  token_type: string
  expires_in: number
  user: User
}

export interface Project {
  id: string
  name: string
  source_type: 'git' | 'archive'
  git_url?: string | null
  tech_stack: Record<string, any>
  total_lines: number
  created_at: string
  latest_task?: TaskSummary | null
  vulnerability_counts?: Record<string, number>
  task_count?: number
}

export interface TaskSummary {
  id: string
  status: TaskStatus
  current_stage: Stage
  security_score?: number | null
  risk_level?: string | null
  started_at?: string | null
  finished_at?: string | null
  created_at?: string | null
}

export type TaskStatus = 'created' | 'running' | 'completed' | 'failed' | 'stopped'
export type Stage = 'recon' | 'code_audit' | 'poc_verify' | 'exploit_chain' | 'report_gen'
export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type VerifyStatus = 'Verified' | 'Unverified'

export interface Task {
  id: string
  project_id?: string | null
  status: TaskStatus
  current_stage: Stage
  sandbox_seq: number
  sandbox_container_id?: string | null
  security_score?: number | null
  risk_level?: string | null
  token_usage: { prompt_tokens?: number; completion_tokens?: number }
  started_at?: string | null
  finished_at?: string | null
  created_at?: string | null
}

export interface TaintNode {
  step: number
  node_type: 'SOURCE' | 'PROPAGATOR' | 'SANITIZER_CHECK' | 'SINK'
  file_path: string
  line_number: number
  code_snippet: string
  variable_name: string
  explanation: string
}

export interface PocEvidence {
  target_endpoint: string
  http_method: string
  raw_request: string
  raw_response: string
  matched_signature: string
  execution_time_ms: number
  status_code?: number | null
  probe_payload?: string | null
  note?: string | null
}

export interface Vulnerability {
  id: string
  task_id: string
  vuln_code: string
  title: string
  category: string
  severity: Severity
  cvss_score: number
  verify_status: VerifyStatus
  file_path: string
  start_line: number
  end_line: number
  taint_path: TaintNode[]
  poc_evidence?: PocEvidence | null
  patch_diff?: string | null
  remediation_advice?: string | null
}

export interface AttackNode {
  id: string
  vuln_id?: string | null
  step_order: number
  label: string
  privilege_level: 'unauthenticated' | 'user' | 'admin' | 'root'
  description: string
}

export interface AttackEdge {
  id: string
  source: string
  target: string
  condition_label: string
}

export interface AttackChain {
  id: string
  task_id: string
  chain_name: string
  impact_summary: string
  dag_nodes: AttackNode[]
  dag_edges: AttackEdge[]
}

export interface TaskDetail {
  task: Task
  project: {
    id: string | null
    name: string | null
    tech_stack: Record<string, any>
    total_lines: number
  }
  stages: Array<{
    stage: Stage
    first_at: string
    last_at: string
    duration_ms: number
    log_count: number
  }>
  metrics: { cpu_percent?: number; memory_mb?: number }
  vulnerability_counts: Record<string, number>
}

export interface LogEvent {
  id: number
  timestamp: string
  stage: Stage
  agent: string
  level: 'DEBUG' | 'INFO' | 'WARN' | 'ERROR'
  message: string
  metrics?: { cpu_percent?: number; memory_mb?: number }
}

export interface DashboardStats {
  project_count: number
  task_count: number
  running_tasks: number
  vulnerability_count: number
  verified_count: number
  verified_ratio: number
  high_risk_count: number
  severity_distribution: Record<string, number>
  category_distribution: Record<string, number>
  category_severity: Record<string, Record<string, number>>
  risk_distribution: Record<string, number>
  recent_tasks: TaskSummary[]
}

export interface ReportResponse {
  json: Record<string, any>
  markdown: string
}

export interface SystemConfig {
  id: number
  sandbox_images: Record<string, string>
  task_timeout_sec: number
  max_concurrent_tasks: number
  llm_provider_config: Record<string, unknown>
  updated_at?: string | null
}
