import { onBeforeUnmount, ref } from 'vue'
import { fetchEventSource } from '@microsoft/fetch-event-source'
import type { LogEvent, TaskStatus } from '@/api/types'

const MAX_LOGS = 5000

export function useTaskStream(taskId: () => string | null) {
  const logs = ref<LogEvent[]>([])
  const connected = ref(false)
  const done = ref(false)
  const status = ref<TaskStatus | null>(null)
  const metrics = ref<{ cpu_percent?: number; memory_mb?: number }>({})
  let controller: AbortController | null = null
  let lastEventId = 0
  let retryTimer: number | null = null
  let stopped = false

  function clear() {
    logs.value = []
  }

  async function connect() {
    const id = taskId()
    if (!id || stopped) return
    controller = new AbortController()
    const token = localStorage.getItem('autosec_token') || ''
    try {
      await fetchEventSource(`/api/v1/tasks/${id}/stream`, {
        signal: controller.signal,
        headers: {
          Authorization: `Bearer ${token}`,
          'Last-Event-ID': String(lastEventId),
        },
        openWhenHidden: true,
        async onopen(response) {
          if (response.ok && response.headers.get('content-type')?.includes('text/event-stream')) {
            connected.value = true
            return
          }
          throw new Error(`SSE 连接失败：HTTP ${response.status}`)
        },
        onmessage(message) {
          if (message.event === 'ready') {
            connected.value = true
            return
          }
          if (message.event === 'done') {
            try {
              const payload = JSON.parse(message.data)
              status.value = payload.status
            } catch {
              /* ignore */
            }
            done.value = true
            connected.value = false
            controller?.abort()
            return
          }
          if (message.event && message.event !== 'log' && message.event !== 'message') return
          if (!message.data) return
          try {
            const event = JSON.parse(message.data) as LogEvent
            if (typeof message.id === 'string' && message.id) {
              lastEventId = Math.max(lastEventId, Number(message.id))
            } else if (typeof event.id === 'number') {
              lastEventId = Math.max(lastEventId, event.id)
            }
            logs.value.push(event)
            if (logs.value.length > MAX_LOGS) logs.value.splice(0, logs.value.length - MAX_LOGS)
            if (event.metrics && Object.keys(event.metrics).length) metrics.value = event.metrics
          } catch {
            /* 忽略非 JSON 心跳 */
          }
        },
        onclose() {
          connected.value = false
          if (!done.value) throw new Error('SSE closed')
        },
        onerror(error) {
          connected.value = false
          // 抛出以阻止库内无限重试，由本 composable 统一退避重连
          throw error
        },
      })
    } catch (error) {
      connected.value = false
      if (stopped || done.value) return
      retryTimer = window.setTimeout(connect, 2000)
    }
  }

  function start() {
    stopped = false
    done.value = false
    connect()
  }

  function stop() {
    stopped = true
    controller?.abort()
    controller = null
    if (retryTimer !== null) window.clearTimeout(retryTimer)
    retryTimer = null
    connected.value = false
  }

  onBeforeUnmount(stop)

  return { logs, connected, done, status, metrics, start, stop, clear }
}
