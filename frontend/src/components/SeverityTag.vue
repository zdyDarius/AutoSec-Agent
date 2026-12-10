<template>
  <span :class="['tag-pill border', meta.bg, meta.border, meta.color]">
    {{ meta.label }}
  </span>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import type { Severity } from '@/api/types'
import { severityMeta } from '@/utils/format'

const props = defineProps<{ severity: Severity | string }>()
const meta = computed(
  () => severityMeta[props.severity as Severity] ?? { label: props.severity, bg: 'bg-slate-800', border: 'border-slate-600', color: 'text-slate-300' },
)
</script>
