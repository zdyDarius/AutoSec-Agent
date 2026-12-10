import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import type { AttackChain, Vulnerability } from '@/api/types'

export const useWorkbenchStore = defineStore('workbench', () => {
  const vulnerabilities = ref<Vulnerability[]>([])
  const attackChains = ref<AttackChain[]>([])
  const selectedVulnId = ref<string | null>(null)
  const activeTaintStep = ref<number>(0)
  const activeChainIndex = ref(0)

  const currentVuln = computed(
    () => vulnerabilities.value.find((v) => v.id === selectedVulnId.value) || null,
  )
  const currentChain = computed(() => attackChains.value[activeChainIndex.value] || null)
  const verifiedCount = computed(
    () => vulnerabilities.value.filter((v) => v.verify_status === 'Verified').length,
  )

  function selectVulnerability(vulnId: string | null, stepIndex = 0) {
    selectedVulnId.value = vulnId
    activeTaintStep.value = stepIndex
  }

  function selectChain(index: number) {
    activeChainIndex.value = index
  }

  function reset() {
    vulnerabilities.value = []
    attackChains.value = []
    selectedVulnId.value = null
    activeTaintStep.value = 0
    activeChainIndex.value = 0
  }

  return {
    vulnerabilities,
    attackChains,
    selectedVulnId,
    activeTaintStep,
    activeChainIndex,
    currentVuln,
    currentChain,
    verifiedCount,
    selectVulnerability,
    selectChain,
    reset,
  }
})
