<template>
  <div class="panel flex h-full min-h-0 flex-col overflow-hidden">
    <div class="panel-title">
      <div class="flex items-center gap-2">
        <el-icon class="text-cyan-300"><Share /></el-icon>
        <span>攻击路径拓扑</span>
      </div>
      <span class="font-mono text-[10px] font-normal text-slate-500">{{ chains.length }} chains</span>
    </div>

    <div v-if="chains.length" class="flex gap-1 overflow-x-auto border-b border-slate-800/60 px-2 py-2">
      <button
        v-for="(chain, index) in chains"
        :key="chain.id"
        :class="[
          'shrink-0 rounded-md border px-2.5 py-1 text-[11px] transition',
          index === activeIndex
            ? 'border-cyan-400/50 bg-cyan-400/10 text-cyan-200'
            : 'border-transparent text-slate-500 hover:text-slate-300',
        ]"
        @click="selectChain(index)"
      >
        {{ chain.chain_name }}
      </button>
    </div>

    <div v-if="!chains.length" class="flex flex-1 flex-col items-center justify-center gap-3 text-center">
      <el-icon :size="34" class="text-slate-600"><Share /></el-icon>
      <div class="text-xs text-slate-500">暂无攻击链<br />需要通过动态验证的漏洞组合才会生成 DAG</div>
    </div>

    <div v-else class="relative min-h-0 flex-1">
      <VueFlow
        :nodes="nodes"
        :edges="edges"
        :default-viewport="{ x: 20, y: 30, zoom: 0.9 }"
        :min-zoom="0.3"
        :max-zoom="1.6"
        fit-view-on-init
        :fit-view-options="{ padding: 0.15, maxZoom: 1.05 }"
        class="h-full w-full"
        @node-click="onNodeClick"
      >
        <template #node-security="nodeProps">
          <div
            :class="[
              'w-[190px] cursor-pointer rounded-lg border bg-ink-900/95 px-3 py-2.5 shadow-card backdrop-blur transition',
              selectedVulnId && nodeProps.data.vulnId === selectedVulnId
                ? 'border-cyan-300 shadow-glow'
                : 'border-slate-700/80 hover:border-cyan-500/40',
            ]"
          >
            <div class="flex items-center justify-between gap-1">
              <span class="font-mono text-[10px] uppercase tracking-wide text-cyan-400/80">
                STEP {{ nodeProps.data.stepOrder }}
              </span>
              <span :class="['tag-pill border px-1.5 py-0 text-[9px]', privilegeClass(nodeProps.data.privilege)]">
                {{ privilegeLabel(nodeProps.data.privilege) }}
              </span>
            </div>
            <div class="mt-1.5 text-[12px] font-medium leading-snug text-slate-100">
              {{ nodeProps.data.label }}
            </div>
            <div class="mt-1 line-clamp-3 text-[10px] leading-4 text-slate-500">
              {{ nodeProps.data.description }}
            </div>
          </div>
        </template>
        <Background pattern-color="#1e293b" :gap="18" :size="1" />
        <Controls :show-interactive="false" />
      </VueFlow>
    </div>

    <div v-if="currentChain" class="border-t border-slate-800/60 px-3 py-2 text-[11px] leading-5 text-slate-400">
      {{ currentChain.impact_summary }}
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { VueFlow } from '@vue-flow/core'
import { Background } from '@vue-flow/background'
import { Controls } from '@vue-flow/controls'
import { MarkerType } from '@vue-flow/core'
import { Share } from '@element-plus/icons-vue'
import type { AttackChain } from '@/api/types'

const props = defineProps<{
  chains: AttackChain[]
  selectedVulnId: string | null
}>()
const emit = defineEmits<{ (e: 'select-vuln', vulnId: string | null): void }>()

const activeIndex = ref(0)
const currentChain = computed(() => props.chains[activeIndex.value] ?? null)

watch(
  () => props.chains.length,
  () => {
    if (activeIndex.value >= props.chains.length) activeIndex.value = 0
  },
)

const nodes = computed(() => {
  const chain = currentChain.value
  if (!chain) return []
  return chain.dag_nodes.map((node) => ({
    id: node.id,
    type: 'security',
    position: {
      x: node.step_order % 2 === 0 ? 120 : 30,
      y: (node.step_order - 1) * 170,
    },
    data: {
      label: node.label,
      description: node.description,
      privilege: node.privilege_level,
      stepOrder: node.step_order,
      vulnId: node.vuln_id,
    },
  }))
})

const edges = computed(() => {
  const chain = currentChain.value
  if (!chain) return []
  return chain.dag_edges.map((edge) => ({
    id: edge.id,
    source: edge.source,
    target: edge.target,
    label: edge.condition_label,
    animated: true,
    markerEnd: MarkerType.ArrowClosed,
    style: { stroke: '#0891b2', strokeWidth: 1.4 },
    labelStyle: { fill: '#94a3b8', fontSize: 9 },
    labelBgStyle: { fill: '#0b1120', fillOpacity: 0.9 },
  }))
})

function onNodeClick(event: any) {
  const vulnId = event?.node?.data?.vulnId
  if (vulnId) emit('select-vuln', vulnId)
}

function selectChain(index: number) {
  activeIndex.value = index
}

function privilegeLabel(level: string): string {
  return (
    { unauthenticated: '未授权', user: '普通用户', admin: '管理员', root: 'Root' } as Record<string, string>
  )[level] ?? level
}

function privilegeClass(level: string): string {
  return (
    {
      unauthenticated: 'border-slate-500/40 bg-slate-500/10 text-slate-300',
      user: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
      admin: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
      root: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
    } as Record<string, string>
  )[level] ?? 'border-slate-600 text-slate-300'
}
</script>
