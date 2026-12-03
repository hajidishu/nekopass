<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api } from './api'

const props = defineProps<{ ruleId: number; managedUserId?: number }>()
const output = ref('正在诊断…')

onMounted(async () => {
  const prefix = props.managedUserId ? `admin/users/${props.managedUserId}/` : ''
  try {
    const result = await api<{ output: string }>(`${prefix}rules/${props.ruleId}/diagnose`, 'POST', {})
    output.value = result.output
  } catch (error) {
    output.value = (error as Error).message
  }
})
</script>

<template>
  <pre class="diagnostic-output" aria-live="polite">{{ output }}</pre>
</template>

<style scoped>
.diagnostic-output {
  margin: 0;
  padding: 14px 16px;
  min-height: 7.5em;
  background: var(--el-fill-color-light);
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 8px;
  color: var(--el-text-color-primary);
  font: 13px/1.65 ui-monospace, Consolas, monospace;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
</style>
