<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex items-center justify-between border-b border-slate-800/60 px-3 py-2">
      <div class="flex items-center gap-2 text-xs text-slate-300">
        <el-icon class="text-cyan-300"><Document /></el-icon>
        <span>修复补丁 Diff</span>
        <span v-if="vuln?.patch_diff" class="tag-pill border border-emerald-400/30 bg-emerald-400/10 text-emerald-300">
          可应用
        </span>
      </div>
      <div class="flex gap-2">
        <el-button size="small" :disabled="!vuln?.patch_diff" @click="copyPatch">复制补丁</el-button>
        <el-button size="small" :disabled="!vuln?.patch_diff" @click="downloadPatch">下载</el-button>
      </div>
    </div>
    <div class="border-b border-slate-800/60 bg-slate-900/30 px-3 py-2 text-[11px] leading-5 text-slate-400">
      <template v-if="vuln?.remediation_advice">{{ vuln.remediation_advice }}</template>
      <template v-else>当前漏洞尚未生成补丁。</template>
    </div>
    <div ref="container" class="min-h-0 flex-1"></div>
    <div v-if="!vuln?.patch_diff" class="px-4 py-10 text-center text-xs text-slate-500">
      暂无 Diff：可能该漏洞为疑似项，或自动修复模板未命中。
    </div>
  </div>
</template>

<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as monaco from 'monaco-editor'
import { Document } from '@element-plus/icons-vue'
import type { Vulnerability } from '@/api/types'
import { api } from '@/api'
import { applyUnifiedDiff, lanuageFromPath } from '@/utils/format'

const props = defineProps<{ vuln: Vulnerability | null; projectId: string | null }>()

const container = ref<HTMLElement | null>(null)
let diffEditor: monaco.editor.IStandaloneDiffEditor | null = null
let originalModel: monaco.editor.ITextModel | null = null
let modifiedModel: monaco.editor.ITextModel | null = null
let requestSeq = 0

function createEditor() {
  if (!container.value) return
  monaco.editor.defineTheme('autosec-diff', {
    base: 'vs-dark',
    inherit: true,
    rules: [],
    colors: {
      'editor.background': '#04070f',
      'diffEditor.insertedTextBackground': 'rgba(16,185,129,0.16)',
      'diffEditor.removedTextBackground': 'rgba(244,63,94,0.16)',
    },
  })
  diffEditor = monaco.editor.createDiffEditor(container.value, {
    theme: 'autosec-diff',
    readOnly: true,
    renderSideBySide: true,
    automaticLayout: true,
    minimap: { enabled: false },
    fontSize: 12,
    lineHeight: 19,
    renderOverviewRuler: false,
    scrollBeyondLastLine: false,
    fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace",
  })
}

async function refresh() {
  if (!props.vuln || !props.projectId) {
    originalModel?.setValue('')
    modifiedModel?.setValue('')
    return
  }
  const seq = ++requestSeq
  try {
    const data = await api.projectFile(props.projectId, props.vuln.file_path)
    if (seq !== requestSeq) return
    const language = lanuageFromPath(props.vuln.file_path)
    const original = data.content
    const modified = props.vuln.patch_diff ? applyUnifiedDiff(original, props.vuln.patch_diff) : original
    if (!originalModel) originalModel = monaco.editor.createModel(original, language)
    else {
      monaco.editor.setModelLanguage(originalModel, language)
      originalModel.setValue(original)
    }
    if (!modifiedModel) modifiedModel = monaco.editor.createModel(modified, language)
    else {
      monaco.editor.setModelLanguage(modifiedModel, language)
      modifiedModel.setValue(modified)
    }
    diffEditor?.setModel({ original: originalModel, modified: modifiedModel })
  } catch {
    originalModel?.setValue('// 无法加载源码文件')
    modifiedModel?.setValue('// 无法加载源码文件')
  }
}

watch(() => props.vuln?.id, refresh)
watch(() => props.vuln?.patch_diff, refresh)

async function copyPatch() {
  if (props.vuln?.patch_diff) await navigator.clipboard.writeText(props.vuln.patch_diff)
}

function downloadPatch() {
  if (!props.vuln?.patch_diff) return
  const blob = new Blob([props.vuln.patch_diff], { type: 'text/x-diff' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `${props.vuln.vuln_code || 'patch'}.diff`
  link.click()
  URL.revokeObjectURL(url)
}

onMounted(() => {
  createEditor()
  refresh()
})
onBeforeUnmount(() => {
  diffEditor?.dispose()
  originalModel?.dispose()
  modifiedModel?.dispose()
})
</script>
