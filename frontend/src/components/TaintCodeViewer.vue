<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex items-center justify-between border-b border-slate-800/60 px-3 py-1.5">
      <div class="flex min-w-0 items-center gap-2 text-xs">
        <el-icon class="text-cyan-300"><Aim /></el-icon>
        <span class="truncate font-mono text-slate-300">{{ vuln?.file_path || '未选择漏洞' }}</span>
        <span v-if="vuln" class="text-slate-500">L{{ vuln.start_line }}–{{ vuln.end_line }}</span>
      </div>
      <div class="flex items-center gap-2">
        <el-button size="small" :disabled="!vuln" @click="openInEditor">定位 Sink</el-button>
      </div>
    </div>

    <div v-if="vuln?.taint_path?.length" class="flex gap-1.5 overflow-x-auto border-b border-slate-800/60 px-3 py-1.5">
      <button
        v-for="node in vuln.taint_path"
        :key="node.step"
        :class="[
          'shrink-0 rounded-md border px-2 py-1 font-mono text-[10px] transition',
          node.step - 1 === activeStep
            ? 'border-cyan-400/60 bg-cyan-400/10 text-cyan-100 shadow-glow'
            : 'border-slate-700/70 bg-slate-900/50 text-slate-400 hover:border-cyan-500/30',
        ]"
        @click="selectStep(node.step - 1)"
      >
        <span class="mr-1 opacity-60">#{{ node.step }}</span>
        <span class="font-medium">{{ node.node_type }}</span>
        <span class="ml-1 opacity-60">L{{ node.line_number }}</span>
      </button>
    </div>

    <div v-if="currentNode" class="line-clamp-2 border-b border-slate-800/60 bg-slate-900/30 px-3 py-1.5 text-[10px] leading-5 text-slate-400">
      <span class="text-cyan-300">{{ currentNode.node_type }}</span>
      <span class="mx-1 text-slate-600">/</span>
      <span class="font-mono text-slate-300">{{ currentNode.variable_name }}</span>
      <span class="mx-1 text-slate-600">·</span>
      {{ currentNode.explanation }}
    </div>

    <div ref="container" class="min-h-0 flex-1"></div>
    <div v-if="error" class="px-3 py-6 text-center text-xs text-rose-300">{{ error }}</div>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as monaco from 'monaco-editor'
import { Aim } from '@element-plus/icons-vue'
import type { Vulnerability } from '@/api/types'
import { api } from '@/api'
import { lanuageFromPath } from '@/utils/format'

const props = defineProps<{
  vuln: Vulnerability | null
  projectId: string | null
  activeStep: number
}>()
const emit = defineEmits<{ (e: 'update:activeStep', value: number): void }>()

const container = ref<HTMLElement | null>(null)
const error = ref('')
let editor: monaco.editor.IStandaloneCodeEditor | null = null
let decorations: monaco.editor.IEditorDecorationsCollection | null = null
let currentPath = ''
let requestSeq = 0

const currentNode = computed(() => props.vuln?.taint_path?.[props.activeStep] ?? null)

function defineTheme() {
  monaco.editor.defineTheme('autosec-dark', {
    base: 'vs-dark',
    inherit: true,
    rules: [],
    colors: {
      'editor.background': '#04070f',
      'editor.lineHighlightBackground': '#0d1830',
      'editorLineNumber.foreground': '#334155',
      'editorGutter.background': '#04070f',
    },
  })
}

function createEditor() {
  if (!container.value) return
  defineTheme()
  editor = monaco.editor.create(container.value, {
    value: '',
    language: 'plaintext',
    theme: 'autosec-dark',
    readOnly: true,
    domReadOnly: true,
    glyphMargin: true,
    minimap: { enabled: false },
    fontSize: 12.5,
    lineHeight: 20,
    scrollBeyondLastLine: false,
    automaticLayout: true,
    renderLineHighlight: 'all',
    padding: { top: 10 },
    fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace",
  })
  decorations = editor.createDecorationsCollection([])
}

async function loadFile() {
  if (!props.vuln || !props.projectId) {
    currentPath = ''
    editor?.setValue('')
    decorations?.clear()
    return
  }
  const seq = ++requestSeq
  const path = props.vuln.file_path
  if (path !== currentPath) {
    error.value = ''
    try {
      const data = await api.projectFile(props.projectId, path)
      if (seq !== requestSeq || !editor) return
      currentPath = path
      const language = lanuageFromPath(path)
      const model = editor.getModel()
      if (model) {
        monaco.editor.setModelLanguage(model, language)
      }
      editor.setValue(data.content)
    } catch (err: any) {
      if (seq !== requestSeq) return
      error.value = err?.message || '无法加载源码文件'
      editor?.setValue(`// 无法加载 ${path}`)
      return
    }
  }
  applyDecorations()
}

function applyDecorations() {
  if (!editor || !decorations || !props.vuln) return
  const entries: monaco.editor.IModelDeltaDecoration[] = []
  props.vuln.taint_path.forEach((node, index) => {
    if (node.file_path && node.file_path !== props.vuln?.file_path) return
    const active = index === props.activeStep
    const cls =
      node.node_type === 'SOURCE'
        ? 'taint-source'
        : node.node_type === 'SINK'
          ? 'taint-sink'
          : node.node_type === 'SANITIZER_CHECK'
            ? 'taint-sanitizer'
            : 'taint-propagator'
    entries.push({
      range: new monaco.Range(node.line_number, 1, node.line_number, 1),
      options: {
        isWholeLine: true,
        className: `${cls}${active ? ' taint-active' : ''}`,
        glyphMarginClassName: cls,
        hoverMessage: { value: `**${node.node_type}** · \`${node.variable_name}\`\n\n${node.explanation}` },
      },
    })
  })
  decorations.set(entries)
  const target = props.vuln.taint_path[props.activeStep]
  if (target) {
    editor.revealLineInCenter(target.line_number, monaco.editor.ScrollType.Smooth)
    editor.setPosition({ lineNumber: target.line_number, column: 1 })
  }
}

function selectStep(index: number) {
  emit('update:activeStep', index)
}

function openInEditor() {
  if (!props.vuln) return
  const sink = props.vuln.taint_path.find((node) => node.node_type === 'SINK')
  const step = sink ? sink.step - 1 : props.vuln.taint_path.length - 1
  emit('update:activeStep', Math.max(0, step))
  applyDecorations()
}

watch(() => props.vuln?.id, loadFile)
watch(() => props.activeStep, applyDecorations)
watch(() => props.vuln?.taint_path, applyDecorations, { deep: true })

onMounted(() => {
  createEditor()
  loadFile()
})
onBeforeUnmount(() => {
  decorations?.clear()
  editor?.dispose()
  editor = null
})
</script>

<style>
.taint-source {
  background: rgba(16, 185, 129, 0.12);
  border-left: 3px solid #10b981;
}
.taint-sink {
  background: rgba(244, 63, 94, 0.14);
  border-left: 3px solid #f43f5e;
}
.taint-propagator {
  background: rgba(245, 158, 11, 0.1);
  border-left: 3px solid #f59e0b;
}
.taint-sanitizer {
  background: rgba(59, 130, 246, 0.1);
  border-left: 3px solid #3b82f6;
}
.taint-active {
  outline: 1px solid rgba(34, 211, 238, 0.45);
  background: rgba(34, 211, 238, 0.12) !important;
}
</style>
