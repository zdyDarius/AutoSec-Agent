<template>
  <div class="panel px-4 py-2.5">
    <div class="flex items-center justify-between">
      <div class="flex items-center gap-2 text-[11px] uppercase tracking-[0.2em] text-slate-500">
        Assessment Pipeline
      </div>
      <span :class="['tag-pill border', statusClass]">{{ statusLabel }}</span>
    </div>
    <div class="mt-2.5 flex items-start">
      <template v-for="(stage, index) in STAGE_ORDER" :key="stage">
        <div class="flex min-w-0 flex-1 flex-col items-center text-center">
          <div
            :class="[
              'flex h-6 w-6 items-center justify-center rounded-full border text-[11px] font-mono transition',
              stepClass(index),
            ]"
          >
            <el-icon v-if="stepState(index) === 'done'"><Check /></el-icon>
            <span v-else-if="stepState(index) === 'active'" class="relative flex h-2 w-2">
              <span class="absolute inline-flex h-full w-full animate-ping rounded-full bg-cyan-300 opacity-75"></span>
              <span class="relative inline-flex h-2 w-2 rounded-full bg-cyan-200"></span>
            </span>
            <span v-else>{{ index + 1 }}</span>
          </div>
          <div :class="['mt-1 text-[11px]', stepState(index) === 'pending' ? 'text-slate-500' : 'text-slate-200']">
            {{ stageMeta[stage].label }}
          </div>
          <div class="mt-0 text-[9px] text-slate-500">{{ stageMeta[stage].agent }}</div>
          <div class="mt-0 font-mono text-[9px] text-cyan-400/60">{{ durationFor(stage) }}</div>
        </div>
        <div v-if="index < STAGE_ORDER.length - 1" class="mt-3 h-px flex-1 bg-slate-700/60">
          <div class="h-px transition-all" :class="index < currentIndex ? 'w-full bg-cyan-400/70' : 'w-0'"></div>
        </div>
      </template>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { Check } from '@element-plus/icons-vue'
import type { Stage, TaskStatus } from '@/api/types'
import { STAGE_ORDER, stageMeta, formatDuration, statusMeta } from '@/utils/format'

const props = defineProps<{
  currentStage: Stage
  status: TaskStatus
  stages?: Array<{ stage: Stage; duration_ms: number }>
}>()

const currentIndex = computed(() => {
  if (props.status === 'completed') return STAGE_ORDER.length
  const index = STAGE_ORDER.indexOf(props.currentStage)
  return index < 0 ? 0 : index
})

const statusLabel = computed(() => statusMeta[props.status]?.label ?? props.status)
const statusClass = computed(() => {
  switch (props.status) {
    case 'completed':
      return 'border-emerald-400/30 bg-emerald-400/10 text-emerald-300'
    case 'running':
      return 'border-cyan-400/30 bg-cyan-400/10 text-cyan-300'
    case 'failed':
      return 'border-rose-400/30 bg-rose-400/10 text-rose-300'
    case 'stopped':
      return 'border-amber-400/30 bg-amber-400/10 text-amber-300'
    default:
      return 'border-slate-600 bg-slate-800/60 text-slate-300'
  }
})

function stepState(index: number): 'done' | 'active' | 'pending' | 'error' {
  if (props.status === 'failed' && index === currentIndex.value) return 'error'
  if (props.status === 'stopped' && index === currentIndex.value) return 'pending'
  if (props.status === 'completed') return 'done'
  if (index < currentIndex.value) return 'done'
  if (index === currentIndex.value) return props.status === 'running' ? 'active' : 'pending'
  return 'pending'
}

function stepClass(index: number): string {
  const state = stepState(index)
  if (state === 'done') return 'border-cyan-400/50 bg-cyan-400/15 text-cyan-200'
  if (state === 'active') return 'border-cyan-300 bg-cyan-400/10 text-cyan-200 shadow-glow'
  if (state === 'error') return 'border-rose-400/60 bg-rose-500/10 text-rose-300'
  return 'border-slate-700 bg-slate-900/60 text-slate-500'
}

function durationFor(stage: Stage): string {
  const record = props.stages?.find((item) => item.stage === stage)
  return record ? formatDuration(record.duration_ms) : '—'
}
</script>
