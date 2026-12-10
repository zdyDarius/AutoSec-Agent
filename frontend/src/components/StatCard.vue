<template>
  <div class="panel relative overflow-hidden px-4 py-3.5">
    <div class="absolute inset-x-0 top-0 h-px" :class="accent"></div>
    <div class="flex items-start justify-between">
      <div class="text-[11px] uppercase tracking-[0.18em] text-slate-500">{{ label }}</div>
      <el-icon :size="16" :class="iconColor"><component :is="icon" /></el-icon>
    </div>
    <div class="stat-value mt-2.5">{{ value }}</div>
    <div class="mt-1 text-[11px] text-slate-500">{{ hint }}</div>
  </div>
</template>

<script setup lang="ts">
withDefaults(
  defineProps<{
    label: string
    value: string | number
    hint?: string
    icon: any
    accent?: string
    iconColor?: string
  }>(),
  {
    hint: '',
    accent: 'bg-cyan-400/60',
    iconColor: 'text-cyan-300/80',
  },
)
</script>
