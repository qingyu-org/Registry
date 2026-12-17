<script setup lang="ts">
import { onMounted, ref } from 'vue'
import Card from '@/components/ui/Card.vue'
import CardContent from '@/components/ui/CardContent.vue'
import CardHeader from '@/components/ui/CardHeader.vue'
import CardTitle from '@/components/ui/CardTitle.vue'
import Badge from '@/components/ui/Badge.vue'
import Button from '@/components/ui/Button.vue'
import Input from '@/components/ui/Input.vue'
import Label from '@/components/ui/Label.vue'
import { adminApi, formatTime, type UserPolicy } from '../api'
import { toastError } from '@/lib/toast'

const policy = ref<UserPolicy | null>(null)
const currentIP = ref('')
const account = ref<{ status: string; expires_at?: string }>({ status: 'enabled' })
const tokenExpiresAt = ref('')
const loading = ref(true)

const checkRegistry = ref('')
const checkImage = ref('')
const checkResult = ref<{
  allowed: boolean
  reason?: string
  detail?: string
  registry: string
  repository: string
  ip: string
} | null>(null)

async function load() {
  try {
    const res = await adminApi.userPermissions()
    policy.value = res.policy
    currentIP.value = res.current_ip
    account.value = res.account
    tokenExpiresAt.value = res.token_expires_at || ''
  } catch (e: any) {
    toastError(e?.message || '加载权限失败')
  } finally {
    loading.value = false
  }
}

async function runCheck() {
  if (!checkImage.value.trim()) return
  try {
    checkResult.value = await adminApi.userAccessCheck({
      registry: checkRegistry.value.trim(),
      image: checkImage.value.trim(),
    })
  } catch (e: any) {
    toastError(e?.message || '检查失败')
  }
}

function modeLabel(mode?: string) {
  switch (mode) {
    case 'all_enabled':
      return '全部已启用源'
    case 'allowlist':
      return '仅白名单'
    case 'deny_all':
      return '全部禁止'
    case 'rules':
      return '按规则'
    case 'any':
      return '不限制'
    default:
      return mode || '不限制'
  }
}

function statusLabel(s: string) {
  if (s === 'enabled') return '正常'
  if (s === 'disabled') return '已停用'
  return '已过期'
}

onMounted(load)
</script>

<template>
  <div class="space-y-4">
    <p v-if="loading" class="text-sm text-muted-foreground">加载中…</p>

    <template v-else-if="policy">
      <div class="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        <Card>
          <CardContent class="pt-5">
            <div class="text-sm text-muted-foreground">账号状态</div>
            <div class="mt-1 font-display text-2xl font-semibold">{{ statusLabel(account.status) }}</div>
            <div class="mt-1 text-xs text-muted-foreground">
              到期：{{ account.expires_at ? formatTime(account.expires_at) : '永久' }}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent class="pt-5">
            <div class="text-sm text-muted-foreground">服务端判定的当前 IP</div>
            <div class="mt-1 font-mono text-lg">{{ currentIP || '-' }}</div>
            <div class="mt-1 text-xs text-muted-foreground">令牌到期：{{ tokenExpiresAt ? formatTime(tokenExpiresAt) : '永久' }}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent class="pt-5">
            <div class="text-sm text-muted-foreground">配额豁免</div>
            <div class="mt-1 font-display text-2xl font-semibold">{{ policy.quota_exempt ? '已豁免' : '受限' }}</div>
            <div class="mt-1 text-xs text-muted-foreground">策略版本 {{ policy.revision }}</div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader><CardTitle>可访问范围</CardTitle></CardHeader>
        <CardContent class="space-y-4 text-sm">
          <div class="flex flex-wrap items-start gap-2">
            <span class="w-28 shrink-0 text-muted-foreground">上游 Registry</span>
            <Badge variant="secondary">{{ modeLabel(policy.registry_mode) }}</Badge>
            <span v-if="policy.registry_grants.length" class="font-mono text-xs">
              {{ policy.registry_grants.join(', ') }}
            </span>
          </div>
          <div class="flex flex-wrap items-start gap-2">
            <span class="w-28 shrink-0 text-muted-foreground">镜像范围</span>
            <Badge variant="secondary">{{ modeLabel(policy.image_mode) }}</Badge>
            <div v-if="policy.image_rules.length" class="space-y-1 font-mono text-xs">
              <div v-for="(r, i) in policy.image_rules" :key="i">
                {{ r.effect }} {{ r.registry || '*' }} {{ r.pattern }}
              </div>
            </div>
          </div>
          <div class="flex flex-wrap items-start gap-2">
            <span class="w-28 shrink-0 text-muted-foreground">管理员 IP 边界</span>
            <Badge variant="secondary">{{ modeLabel(policy.admin_ip_mode) }}</Badge>
            <span v-if="policy.admin_ip_rules.length" class="font-mono text-xs">
              {{ policy.admin_ip_rules.join(', ') }}
            </span>
          </div>
          <div class="flex flex-wrap items-start gap-2">
            <span class="w-28 shrink-0 text-muted-foreground">个人 IP 白名单</span>
            <span class="font-mono text-xs">
              {{ policy.personal_ip_rules.length ? policy.personal_ip_rules.join(', ') : '未设置（不额外限制）' }}
            </span>
          </div>
          <p class="text-xs text-muted-foreground">
            个人白名单只能收窄管理员边界，不能放宽管理员限制。
          </p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>访问诊断</CardTitle></CardHeader>
        <CardContent class="space-y-3">
          <div class="grid gap-3 md:grid-cols-3">
            <div class="space-y-2">
              <Label>Registry（留空自动识别）</Label>
              <Input v-model="checkRegistry" placeholder="ghcr.io" />
            </div>
            <div class="space-y-2 md:col-span-2">
              <Label>镜像</Label>
              <Input v-model="checkImage" placeholder="nginx:latest" />
            </div>
          </div>
          <Button @click="runCheck">检查是否允许访问</Button>
          <div v-if="checkResult" class="rounded-lg border border-border/70 p-3 text-sm">
            <div class="flex items-center gap-2">
              <Badge :variant="checkResult.allowed ? 'secondary' : 'danger'">
                {{ checkResult.allowed ? '允许' : '拒绝' }}
              </Badge>
              <span class="font-mono text-xs">{{ checkResult.registry }}/{{ checkResult.repository }}</span>
            </div>
            <div v-if="checkResult.detail" class="mt-2 text-xs text-muted-foreground">{{ checkResult.detail }}</div>
            <div class="mt-1 text-xs text-muted-foreground">判定 IP：{{ checkResult.ip }}</div>
          </div>
        </CardContent>
      </Card>
    </template>
  </div>
</template>
