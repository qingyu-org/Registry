<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import Button from '@/components/ui/Button.vue'
import Input from '@/components/ui/Input.vue'
import Label from '@/components/ui/Label.vue'
import Select from '@/components/ui/Select.vue'
import Switch from '@/components/ui/Switch.vue'
import Textarea from '@/components/ui/Textarea.vue'
import Card from '@/components/ui/Card.vue'
import CardContent from '@/components/ui/CardContent.vue'
import CardHeader from '@/components/ui/CardHeader.vue'
import CardTitle from '@/components/ui/CardTitle.vue'
import Badge from '@/components/ui/Badge.vue'
import DataTable from '@/components/ui/DataTable.vue'
import { adminApi, formatTime, type ImageRule, type User, type UserPolicy } from '../api'
import { useAuth } from '../auth'
import { toastError, toastSuccess } from '@/lib/toast'
import { pageSlice } from '@/lib/table'

const roleOptions = [
  { value: 'user', label: '普通用户' },
  { value: 'admin', label: '管理员' },
]
const statusOptions = [
  { value: 'enabled', label: '启用' },
  { value: 'disabled', label: '停用' },
]
const registryModeOptions = [
  { value: 'all_enabled', label: '全部已启用源' },
  { value: 'allowlist', label: '仅白名单' },
  { value: 'deny_all', label: '全部禁止' },
]
const imageModeOptions = [
  { value: 'any', label: '不限制' },
  { value: 'rules', label: '按规则' },
  { value: 'deny_all', label: '全部禁止' },
]
const ipModeOptions = [
  { value: 'any', label: '不限制' },
  { value: 'allowlist', label: '仅白名单' },
  { value: 'deny_all', label: '全部禁止' },
]

const items = ref<User[]>([])
const username = ref('')
const password = ref('')
const role = ref('user')
const tablePage = ref(1)
const tablePageSize = 10
const { user: me } = useAuth()

// Policy editor state
const editing = ref<User | null>(null)
const policy = ref<UserPolicy | null>(null)
const saving = ref(false)

const form = ref({
  status: 'enabled',
  disabled_reason: '',
  expires_at: '',
  daily_pull_limit: '30',
  monthly_pull_limit: '0',
  daily_egress_mib: '0',
  monthly_egress_mib: '0',
  max_concurrent_transfers: '6',
  request_rate_per_second: '5',
  request_burst: '20',
  egress_kib_per_second: '0',
  quota_exempt: false,
  registry_mode: 'all_enabled',
  registry_grants: '',
  image_mode: 'any',
  image_rules: '',
  admin_ip_mode: 'any',
  admin_ip_rules: '',
})

const MIB = 1024 * 1024
const KIB = 1024

const personalIPs = computed(() => policy.value?.personal_ip_rules?.join(', ') || '无')

function toLocalInput(iso?: string) {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function fromLocalInput(v: string) {
  if (!v) return ''
  const d = new Date(v)
  if (Number.isNaN(d.getTime())) return ''
  return d.toISOString()
}

function num(v: string, fallback = 0) {
  const n = Number(v)
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback
}

async function load() {
  const res = await adminApi.users()
  items.value = res.items
}

async function openPolicy(u: User) {
  editing.value = u
  try {
    const res = await adminApi.userPolicy(u.id)
    policy.value = res.policy
    form.value = {
      status: res.user.status || 'enabled',
      disabled_reason: res.user.disabled_reason || '',
      expires_at: toLocalInput(res.user.expires_at),
      daily_pull_limit: String(res.user.daily_pull_limit ?? 30),
      monthly_pull_limit: String(res.user.monthly_pull_limit ?? 0),
      daily_egress_mib: String(Math.round((res.user.daily_egress_bytes || 0) / MIB)),
      monthly_egress_mib: String(Math.round((res.user.monthly_egress_bytes || 0) / MIB)),
      max_concurrent_transfers: String(res.user.max_concurrent_transfers ?? 6),
      request_rate_per_second: String(res.user.request_rate_per_second ?? 5),
      request_burst: String(res.user.request_burst ?? 20),
      egress_kib_per_second: String(Math.round((res.user.egress_bytes_per_second || 0) / KIB)),
      quota_exempt: !!res.user.quota_exempt,
      registry_mode: res.policy.registry_mode || 'all_enabled',
      registry_grants: (res.policy.registry_grants || []).join(', '),
      image_mode: res.policy.image_mode || 'any',
      image_rules: (res.policy.image_rules || [])
        .map((r) => `${r.effect} ${r.registry || '*'} ${r.pattern}`)
        .join('\n'),
      admin_ip_mode: res.policy.admin_ip_mode || 'any',
      admin_ip_rules: (res.policy.admin_ip_rules || []).join(', '),
    }
  } catch (e: any) {
    toastError(e?.message || '加载策略失败')
  }
}

function parseRules(text: string): ImageRule[] {
  const rules: ImageRule[] = []
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (!line) continue
    const parts = line.split(/\s+/)
    if (parts.length < 2) throw new Error(`规则格式应为「allow|deny 源 模式」：${line}`)
    const effect = parts[0] === 'deny' ? 'deny' : parts[0] === 'allow' ? 'allow' : null
    if (!effect) throw new Error(`规则动作只能是 allow 或 deny：${line}`)
    let registry = ''
    let pattern = ''
    if (parts.length >= 3) {
      registry = parts[1] === '*' ? '' : parts[1]
      pattern = parts.slice(2).join(' ')
    } else {
      pattern = parts[1]
    }
    rules.push({ effect, registry, pattern })
  }
  return rules
}

function splitList(text: string) {
  return text
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean)
}

async function savePolicy() {
  if (!editing.value) return
  saving.value = true
  try {
    const rules = parseRules(form.value.image_rules)
    await adminApi.updateUser(editing.value.id, {
      status: form.value.status,
      disabled_reason: form.value.disabled_reason,
      expires_at: fromLocalInput(form.value.expires_at),
      daily_pull_limit: num(form.value.daily_pull_limit),
      monthly_pull_limit: num(form.value.monthly_pull_limit),
      daily_egress_bytes: num(form.value.daily_egress_mib) * MIB,
      monthly_egress_bytes: num(form.value.monthly_egress_mib) * MIB,
      max_concurrent_transfers: num(form.value.max_concurrent_transfers),
      request_rate_per_second: num(form.value.request_rate_per_second),
      request_burst: num(form.value.request_burst),
      egress_bytes_per_second: num(form.value.egress_kib_per_second) * KIB,
      quota_exempt: form.value.quota_exempt,
      registry_mode: form.value.registry_mode,
      image_mode: form.value.image_mode,
      admin_ip_mode: form.value.admin_ip_mode,
    })
    await adminApi.putUserPolicy(editing.value.id, {
      registry_grants: splitList(form.value.registry_grants),
      image_rules: rules,
      admin_ip_rules: splitList(form.value.admin_ip_rules),
    })
    toastSuccess('策略已保存')
    await load()
    await openPolicy(editing.value)
  } catch (e: any) {
    toastError(e?.message || '保存失败')
  } finally {
    saving.value = false
  }
}

async function create() {
  try {
    await adminApi.createUser({ username: username.value, password: password.value, role: role.value })
    username.value = ''
    password.value = ''
    toastSuccess('用户已创建')
    await load()
  } catch (e: any) {
    toastError(e?.message || '创建失败')
  }
}

async function remove(id: number) {
  if (!window.confirm('确认删除该用户？')) return
  try {
    await adminApi.deleteUser(id)
    toastSuccess('已删除')
    if (editing.value?.id === id) editing.value = null
    await load()
  } catch (e: any) {
    toastError(e?.message || '删除失败')
  }
}

async function resetPwd(u: User) {
  const pwd = window.prompt(`为 ${u.username} 设置新密码（至少 8 位）`)
  if (!pwd) return
  try {
    await adminApi.updateUser(u.id, { password: pwd })
    toastSuccess('密码已重置')
  } catch (e: any) {
    toastError(e?.message || '重置失败')
  }
}

async function renameUser(u: User) {
  const name = window.prompt(`修改 ${u.username} 的用户名`, u.username)
  if (!name || name.trim() === u.username) return
  try {
    await adminApi.updateUser(u.id, { username: name.trim() })
    toastSuccess('用户名已更新')
    await load()
  } catch (e: any) {
    toastError(e?.message || '修改失败')
  }
}

async function toggleStatus(u: User) {
  const next = (u.status || 'enabled') === 'enabled' ? 'disabled' : 'enabled'
  if (next === 'disabled' && !window.confirm(`停用 ${u.username}？停用后该账号无法登录，令牌立即不可用。`)) return
  try {
    await adminApi.updateUser(u.id, { status: next })
    toastSuccess(next === 'disabled' ? '账号已停用' : '账号已启用')
    await load()
  } catch (e: any) {
    toastError(e?.message || '操作失败')
  }
}

function fmtBytes(n?: number) {
  if (!n) return '不限'
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(1)} GiB`
  if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(1)} MiB`
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`
  return `${n} B`
}

function quotaText(u: User) {
  const day = u.daily_pull_limit === 0 ? '∞' : String(u.daily_pull_limit)
  const month = !u.monthly_pull_limit ? '∞' : String(u.monthly_pull_limit)
  return `${day} / ${month}`
}

onMounted(load)
</script>

<template>
  <div class="space-y-4">
    <Card>
      <CardHeader>
        <CardTitle>创建用户</CardTitle>
      </CardHeader>
      <CardContent class="grid gap-3 md:grid-cols-4">
        <div class="space-y-2">
          <Label>用户名</Label>
          <Input v-model="username" />
        </div>
        <div class="space-y-2">
          <Label>密码</Label>
          <Input v-model="password" type="password" />
        </div>
        <div class="space-y-2">
          <Label>角色</Label>
          <Select v-model="role" :options="roleOptions" />
        </div>
        <div class="flex items-end">
          <Button class="w-full rounded-xl" @click="create">创建</Button>
        </div>
      </CardContent>
    </Card>

    <Card>
      <CardContent class="pt-5">
        <DataTable
          v-model:page="tablePage"
          min-width="960px"
          max-height="28rem"
          :paginate="items.length > tablePageSize"
          :total="items.length"
          :page-size="tablePageSize"
        >
          <template #head>
            <tr>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">ID</th>
              <th class="px-3 py-2.5 font-medium">用户名</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">角色</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">状态</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">到期</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">次数 日/月</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">日流量</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">并发</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">最近登录</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">操作</th>
            </tr>
          </template>
          <tr
            v-for="u in pageSlice(items, tablePage, tablePageSize)"
            :key="u.id"
            class="border-t border-border/70"
            :class="editing?.id === u.id ? 'bg-primary/5' : ''"
          >
            <td class="px-3 py-2.5 whitespace-nowrap">{{ u.id }}</td>
            <td class="px-3 py-2.5 font-medium">
              <span class="truncate">{{ u.username }}</span>
              <Badge v-if="u.must_change_password" variant="danger" class="ml-2">需改密</Badge>
              <Badge v-if="u.quota_exempt" variant="secondary" class="ml-2">免配额</Badge>
            </td>
            <td class="px-3 py-2.5 whitespace-nowrap">
              <Badge :variant="u.role === 'admin' ? 'default' : 'secondary'">{{ u.role }}</Badge>
            </td>
            <td class="px-3 py-2.5 whitespace-nowrap">
              <Badge :variant="(u.status || 'enabled') === 'enabled' ? 'secondary' : 'danger'">
                {{ (u.status || 'enabled') === 'enabled' ? '启用' : '停用' }}
              </Badge>
            </td>
            <td class="px-3 py-2.5 whitespace-nowrap">{{ u.expires_at ? formatTime(u.expires_at) : '永久' }}</td>
            <td class="px-3 py-2.5 tabular-nums whitespace-nowrap">{{ quotaText(u) }}</td>
            <td class="px-3 py-2.5 tabular-nums whitespace-nowrap">{{ fmtBytes(u.daily_egress_bytes) }}</td>
            <td class="px-3 py-2.5 tabular-nums whitespace-nowrap">
              {{ u.max_concurrent_transfers === 0 ? '∞' : u.max_concurrent_transfers }}
            </td>
            <td class="px-3 py-2.5 whitespace-nowrap">{{ formatTime(u.last_login_at) }}</td>
            <td class="px-3 py-2.5">
              <div class="flex flex-nowrap items-center gap-1">
                <Button size="sm" variant="ghost" @click="openPolicy(u)">策略</Button>
                <Button size="sm" variant="ghost" @click="toggleStatus(u)">
                  {{ (u.status || 'enabled') === 'enabled' ? '停用' : '启用' }}
                </Button>
                <Button size="sm" variant="ghost" @click="renameUser(u)">改名</Button>
                <Button size="sm" variant="ghost" @click="resetPwd(u)">重置密码</Button>
                <Button size="sm" variant="outline" :disabled="u.id === me?.id" @click="remove(u.id)">删除</Button>
              </div>
            </td>
          </tr>
        </DataTable>
        <p v-if="!items.length" class="py-6 text-center text-sm text-muted-foreground">暂无用户</p>
      </CardContent>
    </Card>

    <Card v-if="editing">
      <CardHeader>
        <div class="flex items-center justify-between gap-3">
          <CardTitle>配额与权限 · {{ editing.username }}</CardTitle>
          <div class="flex items-center gap-2">
            <Button size="sm" variant="ghost" @click="editing = null">关闭</Button>
            <Button size="sm" :disabled="saving" @click="savePolicy">{{ saving ? '保存中…' : '保存' }}</Button>
          </div>
        </div>
      </CardHeader>
      <CardContent class="space-y-6">
        <div class="space-y-3">
          <div class="text-sm font-medium">账号</div>
          <div class="grid gap-3 md:grid-cols-3">
            <div class="space-y-2">
              <Label>状态</Label>
              <Select v-model="form.status" :options="statusOptions" />
            </div>
            <div class="space-y-2">
              <Label>到期时间（留空为永久）</Label>
              <Input v-model="form.expires_at" type="datetime-local" />
            </div>
            <div class="space-y-2">
              <Label>停用原因</Label>
              <Input v-model="form.disabled_reason" placeholder="可选" />
            </div>
          </div>
        </div>

        <div class="space-y-3">
          <div class="text-sm font-medium">配额（0 表示不限制）</div>
          <div class="grid gap-3 md:grid-cols-3">
            <div class="space-y-2">
              <Label>每日拉取次数</Label>
              <Input v-model="form.daily_pull_limit" type="number" min="0" />
            </div>
            <div class="space-y-2">
              <Label>每月拉取次数</Label>
              <Input v-model="form.monthly_pull_limit" type="number" min="0" />
            </div>
            <div class="space-y-2">
              <Label>最大并发传输</Label>
              <Input v-model="form.max_concurrent_transfers" type="number" min="0" />
            </div>
            <div class="space-y-2">
              <Label>每日流量上限（MiB）</Label>
              <Input v-model="form.daily_egress_mib" type="number" min="0" />
            </div>
            <div class="space-y-2">
              <Label>每月流量上限（MiB）</Label>
              <Input v-model="form.monthly_egress_mib" type="number" min="0" />
            </div>
            <div class="space-y-2">
              <Label>带宽上限（KiB/s）</Label>
              <Input v-model="form.egress_kib_per_second" type="number" min="0" />
            </div>
            <div class="space-y-2">
              <Label>请求速率（次/秒）</Label>
              <Input v-model="form.request_rate_per_second" type="number" min="0" />
            </div>
            <div class="space-y-2">
              <Label>请求突发</Label>
              <Input v-model="form.request_burst" type="number" min="0" />
            </div>
            <div class="flex items-end gap-3 pb-2">
              <Switch v-model:checked="form.quota_exempt" />
              <div class="text-sm">
                <div>豁免配额限制</div>
                <div class="text-xs text-muted-foreground">仍记录用量</div>
              </div>
            </div>
          </div>
        </div>

        <div class="space-y-3">
          <div class="text-sm font-medium">访问范围</div>
          <div class="grid gap-3 md:grid-cols-3">
            <div class="space-y-2">
              <Label>Registry 范围</Label>
              <Select v-model="form.registry_mode" :options="registryModeOptions" />
            </div>
            <div class="space-y-2 md:col-span-2">
              <Label>Registry 白名单（逗号分隔）</Label>
              <Input v-model="form.registry_grants" placeholder="docker.io, ghcr.io" />
            </div>
            <div class="space-y-2">
              <Label>镜像范围</Label>
              <Select v-model="form.image_mode" :options="imageModeOptions" />
            </div>
            <div class="space-y-2 md:col-span-2">
              <Label>镜像规则（每行一条：allow|deny 源 模式，源用 * 表示全部）</Label>
              <Textarea v-model="form.image_rules" class="min-h-24" placeholder="allow docker.io library/*" />
            </div>
            <div class="space-y-2">
              <Label>管理员 IP 范围</Label>
              <Select v-model="form.admin_ip_mode" :options="ipModeOptions" />
            </div>
            <div class="space-y-2 md:col-span-2">
              <Label>管理员 IP 白名单（逗号分隔，支持 CIDR）</Label>
              <Input v-model="form.admin_ip_rules" placeholder="10.0.0.0/8, 203.0.113.5" />
            </div>
          </div>
          <p class="text-xs text-muted-foreground">用户个人 IP 白名单：{{ personalIPs }}</p>
        </div>
      </CardContent>
    </Card>
  </div>
</template>
