# 配额与权限精细化 · 实现说明（v1.6.0）

对应设计稿：《清羽镜像 Registry 配额与权限设计方案》（需求参谋交付）。
本文记录**实际落地的范围、数据结构、执行点、与设计稿的差异以及未实施项**，用于审查核对。

> 第二轮修订：根据审查报告修复了 B1–B3、I1–I12、S1，并更正了本文对设计差异的描述（I13）。
> 第三轮修订：修复 R2-01 至 R2-07（共享计费与失败接管、会话创建串行化、部分写入计次、提交意图粘性、结算失败入队重试、HEAD 跳过准入、日志查询串重复输出）。
> 第四轮修订：修复 R3-01 至 R3-06（共享预占失败后保留映射以便接管、编码令牌路径/重复查询参数脱敏、离线早退释放入队、主体锁表引用计数回收、匿名请求共享 admission 收尾）。
> 第五轮修订：修复 R4 两项与锁粒度：匿名成功 blob 同样标记共享成功（`recordPullBytes`/blob handler）；后台重试在共享对象仍有引用时跳过（`trySettle` 检查 refs/settling），不抢在接管请求交付前释放；结算在全局映射锁之外执行，`settling` + channel 只阻塞同一会话的 attach。

## 1. 落地范围

| 设计项 | 状态 | 说明 |
| --- | --- | --- |
| `daily_pull_limit=0` 语义冲突修复 | 已实现 | `scanUser` 不再把 `<=0` 改写为 30；只有 NULL/负数才回退默认值 |
| 账号状态（启用/停用） | 已实现 | `users.status`，停用后登录、会话、令牌、离线下载全部拒绝 |
| 账号有效期 | 已实现 | `users.expires_at`（存 UTC），按请求动态判定，不依赖清理任务；过期后只读 |
| 强制改密覆盖资源入口 | 已实现 | 令牌路径、离线 prepare/兑换、流式传输中（每秒重检）均拒绝 |
| 原子次数准入（日/月） | 已实现 | `quota_buckets` 单事务「检查 + 预占」；**按拉取会话去重**（`pull_sessions.billed`），同周期并行 blob 只准入一次；同周期请求共享一个计费对象，任一请求交付即标记成功，最后一个结束的请求按共享结果结算 |
| 拉取会话创建串行化 | 已实现 | 同一主体（IP/用户 + Registry + 仓库）的查找/创建加**引用计数互斥锁**，结束后从锁表删除，不会随历史主体增长 |
| 有效交付才计次 | 已实现 | 仅当 GET blob 的 2xx 响应实际写出 >0 字节才提交次数（含 `n>0` 且带错误的部分写入）；HEAD/零字节/失败响应释放预占并清除会话计费位；HEAD 在准入前按方法分流 |
| 提交意图粘性 | 已实现 | `QuotaAdmission.Commit()` 一旦尝试就将意图锁存，后续 `Release()` 会重试提交而不是释放已交付次数 |
| 日/月流量配额 | 已实现 | 计量客户端实际写入字节，分块预占（余额不足整块时按需申请小块）、提交、释放 |
| 并发传输上限 | 已实现 | Docker blob 与离线 tar 共享同一主体计数（`max_concurrent_transfers`，0=不限） |
| 请求速率/突发 | 已实现 | Docker 与离线下载共用每用户令牌桶（`request_rate_per_second` / `request_burst`） |
| 带宽上限 | 已实现 | 每用户共享字节桶，写入端按配额节流 |
| 配额豁免 | 已实现 | `quota_exempt` 跳过限额，仍记录用量 |
| 令牌有效期 | 已实现 | `user_access_tokens.expires_at`，过期返回 401 |
| Registry 授权 | 已实现 | `registry_mode` + `user_registry_grants`；域名规范化折叠 Docker Hub 别名 |
| 全局 Registry 开关覆盖所有入口 | 已实现 | 离线 prepare/信息/下载与 Docker 路径一致校验 Docker Hub 与各 Registry 的启用状态 |
| 镜像规则 | 已实现 | `image_mode` + `user_image_rules`，支持 `*` 段内、`**` 整段；同层 deny 优先 |
| 管理员 IP 边界 | 已实现 | `admin_ip_mode` + `admin_user_ip_rules`（CIDR 归一化），与个人白名单取交集；个人白名单查询失败时 fail closed |
| 离线下载接入身份/权限/配额 | 已实现 | 登录态 prepare 接口、票据绑定用户、兑换重检权限、原子预占次数、共享并发与速率、流量计量 |
| 显式凭证失败不降级 | 已实现 | 携带无效/过期/停用凭证的离线请求返回 401/403，不会退化为匿名 |
| 全局 IP 豁免边界 | 已实现 | 白名单仅豁免匿名 IP 限流，不再豁免用户配额与权限 |
| 计量失败不放行 | 已实现 | 配额后端不可用返回 503；结算失败保留待结算块与 admissions（含离线早退释放路径），并由后台队列每 2 秒重试；共享预占结算失败的映射保留，后续请求可接管并升级为提交，后台重试在接管请求仍在进行时不会提前释放 |
| 最后管理员保护 | 已实现 | 到期时间按绝对时刻比较；检查与写入在同一事务；删除同理 |
| 管理端更新原子性 | 已实现 | `PATCH /users/:id` 的全部字段（用户名/角色/密码/策略/令牌期限/会话）单事务 |
| 访问日志脱敏 | 已实现 | 自定义 gin access logger：按请求 URL 路径与查询串构造输出；令牌路径段先解码再识别（拦截百分号编码），查询参数按键是否存在脱敏全部值（`token`/`oauth_token`） |
| 审计事件 | 已实现（精简） | 用户策略/状态/删除变更写 `audit_events`，提供查询接口 |
| 策略模拟 | 已实现 | `POST /api/admin/policy-evaluations` 只读判定，不消耗配额 |
| 多令牌 / token scope | 未实现 | 仍为每用户一枚 8 位令牌 |
| 用户配额 NULL 继承 / 站点默认 / ceiling | 未实现 | 见「差异与后续」第 2 条 |
| 超额降速（throttle 模式） | 未实现 | 超额一律拒绝；带宽上限为独立配额 |
| 时段访问窗口 | 未实现 | |
| 多实例协调 / 崩溃租约恢复 | 未实现 | 仅单实例 SQLite；崩溃残留的 `reserved` 直到周期结束 |
| v2 计费拉取周期归并（时间槽 + root digest） | 未实现 | 沿用现有 manifest→blob 会话归并语义 |
| 私有上游凭证 / Docker login | 未实现 | |

## 2. 数据结构

### 2.1 `users` 新增列（`src/db/migrate_quota.go`）

```
status TEXT NOT NULL DEFAULT 'enabled'
disabled_reason TEXT NOT NULL DEFAULT ''
expires_at TEXT                      -- NULL = 永久，写入时归一化为 UTC
monthly_pull_limit INTEGER NOT NULL DEFAULT 0
daily_egress_bytes INTEGER NOT NULL DEFAULT 0
monthly_egress_bytes INTEGER NOT NULL DEFAULT 0
max_concurrent_transfers INTEGER NOT NULL DEFAULT 0   -- 旧账号不限；新账号由 CreateUser 写 6
request_rate_per_second INTEGER NOT NULL DEFAULT 0     -- 旧账号不限；新账号写 5
request_burst INTEGER NOT NULL DEFAULT 0               -- 旧账号不限；新账号写 20
egress_bytes_per_second INTEGER NOT NULL DEFAULT 0
registry_mode TEXT NOT NULL DEFAULT 'all_enabled'
image_mode TEXT NOT NULL DEFAULT 'any'
admin_ip_mode TEXT NOT NULL DEFAULT 'any'
quota_exempt INTEGER NOT NULL DEFAULT 0
policy_revision INTEGER NOT NULL DEFAULT 1
```

所有限额为 0 表示不限制；负数、浮点、超范围在 `ValidateUserPolicyPatch` 拒绝。
新账号默认值由 `CreateUser` / `EnsureDefaultAdmin` 显式写入（6 / 5 / 20），
旧账号在 ALTER 时得到 0（不限），升级不会让既有负载开始被限流。

### 2.2 新增表与列

- `user_registry_grants(user_id, domain)` 主键 `(user_id, domain)`
- `user_image_rules(id, user_id, effect allow|deny, registry, pattern, created_at)`
- `admin_user_ip_rules(id, user_id, cidr, created_at)` 唯一 `(user_id, cidr)`
- `quota_buckets(subject_type, subject_key, metric, period, period_start_ms, period_end_ms, used, reserved)`
- `audit_events(...)`、`schema_migrations(version, applied_at)`
- `user_access_tokens.expires_at`、`pull_sessions.billed`

### 2.3 迁移

`migrateQuota()` 在 `schema_migrations.version=2` 未记录时，于**单个事务**内完成建表、补列、
回填与版本写入，失败整体回滚；已记录则直接跳过。

回填内容：按旧 `layer_count > 0` 语义，把当日/当月已消费次数写入 `quota_buckets`，
避免升级后当日额度被清零；`INSERT ... ON CONFLICT DO UPDATE SET used = MAX(used, excluded.used)`
保证重复执行不累加。

## 3. 执行点

| 入口 | 位置 | 行为 |
| --- | --- | --- |
| Registry 令牌路径鉴权 | `handlers/docker_auth_path.go` | 令牌格式、过期、账号状态、强制改密、管理员 IP 边界 + 个人 IP 白名单 |
| Registry 请求 | `handlers/docker.go` `ProxyDockerRegistryGin` | 账号状态 + 请求速率；安装计量写入器；结束时结算次数预占 |
| 目标解析后鉴权 | `handleRegistryRequest` / `handleMultiRegistryRequest` | `enforceUserAccess`：账号 → IP → Registry → 镜像 |
| 拉取次数 | `handlers/pulltrack.go` + `db.AdmitPullForSession` | 先建/复用会话（主体互斥），再在**同一事务**内占用会话计费位并预占次数；同周期请求共享 `sessionAdmission`（引用计数 + 共享成功位），首个正文字节标记成功（登录请求经 meter writer，匿名请求经 blob handler / `recordPullBytes`），最后一个请求结束按共享结果提交或释放；无字节释放并清除计费位；结算在全局映射锁之外进行，失败保留映射交由后台重试或接管 |
| 流量 | `handlers/quota_writer.go` | 2xx/3xx 响应体按块预占→提交；错误响应不计费；每秒重检账号状态；`n>0` 带错误的部分写入仍计次；结算失败的块保留并后台重试 |
| 并发 | `handlers/access.go` `acquireTransferSlot`、`handlers/offline_access.go` `acquireOfflineTransfer` | Docker blob 与离线 tar 共用同一计数 |
| 离线 prepare | `handlers/offline_access.go` | 登录态 `POST /api/admin/user/image-downloads|image-batches`；校验权限后发票据 |
| 离线兑换 | `handlers/imagetar.go` | 按票据绑定用户重检权限、原子预占次数（成功提交/失败释放）、取并发槽、计量流量 |
| 控制台鉴权 | `handlers/auth.go` `AuthRequired` | 停用拒绝；过期仅只读；强制改密覆盖所有登录方式 |
| 访问日志 | `main.go` `redactingLogger` | 脱敏令牌路径与下载票据 |

匿名路径保持原语义：按 IP 滚动窗口次数限制，`security.whitelist` 仅豁免匿名限流。

## 4. API

### 管理端（新增/扩展）

- `PATCH /api/admin/users/:id`：`status`、`disabled_reason`、`expires_at`、`monthly_pull_limit`、
  `daily_egress_bytes`、`monthly_egress_bytes`、`max_concurrent_transfers`、`request_rate_per_second`、
  `request_burst`、`egress_bytes_per_second`、`registry_mode`、`image_mode`、`admin_ip_mode`、
  `quota_exempt`、`token_expires_at`。全部字段单事务；最后一个可用管理员不能降级/停用/设置到期（`LAST_ADMIN`）。
- `GET /api/admin/users/:id/policy`、`PUT /api/admin/users/:id/policy`（权限与规则；单事务）
- `GET /api/admin/users/:id/usage`：返回 v2 配额快照
- `POST /api/admin/policy-evaluations`：只读模拟判定
- `GET /api/admin/audit-events`

### 用户端（新增/扩展）

- `GET /api/admin/user/quota`：v2 快照 + 兼容 v1 字段
- `GET /api/admin/user/permissions`：策略、当前 IP、账号状态
- `POST /api/admin/user/access-check`：本人访问诊断
- `POST /api/admin/user/image-downloads`、`POST /api/admin/user/image-batches`：登录态离线下载票据

### 错误契约

Docker 路径返回 Docker 兼容 JSON：`errors[{code,message,detail{reason,resets_at}}]`。
额度类错误 429 + `Retry-After`；配额后端不可用 503 `QUOTA_BACKEND_UNAVAILABLE`。
`reason` 取值：`DAILY_PULL_LIMIT`、`MONTHLY_PULL_LIMIT`、`TRAFFIC_LIMIT`、`CONCURRENCY_LIMIT`、
`REQUEST_RATE_LIMIT`、`REGISTRY_DENIED`、`IMAGE_DENIED`、`IP_DENIED`、`ACCOUNT_DISABLED`、
`ACCOUNT_EXPIRED`、`MUST_CHANGE_PASSWORD`、`QUOTA_BACKEND_UNAVAILABLE`。

## 5. 前端

- 用户管理页：列表展示角色、启停、到期、日/月次数、日流量、并发；「策略」面板编辑账号状态/到期、
  全部配额字段、Registry/镜像/管理员 IP 范围与规则。
- 用户概览：日/月次数、日/月流量、并发、带宽、账号状态与时区。
- 「我的权限」页：账号状态、服务端判定 IP、可访问范围、访问诊断。

## 6. 与设计稿的差异及原因

1. **未拆出独立 `user_policies` 表**：配额与权限字段直接挂在 `users` 上，减少联表与迁移复杂度。
2. **未实现「NULL 继承站点默认 + ceiling」**：设计稿中用户配额可为 NULL 表示继承站点默认、
   另有站点 `quota_defaults_v2` 与 `quota_ceilings_v2`；本次实现为**用户显式值**（0=不限），
   没有站点默认与 ceiling 层。`PATCH` 中字段省略=不修改、显式值=直接生效，没有 null 继承语义。
   该项属于**未实施范围**，如需按设计落地需另行安排。
3. **新用户默认 `registry_mode=all_enabled`**：设计建议 `allowlist` 仅 docker.io。这里沿用「全部已启用源」
   以避免升级后已有用户被意外收窄；管理员可逐用户改为白名单。
4. **多令牌未实施**：保持每用户一枚 8 位令牌，新增令牌有效期。
5. **计费周期沿用现有会话归并**：未引入 10 分钟时间槽与 root digest 归并（设计 P1）。
6. **流量超额一律拒绝**：未实现 `throttle` 降速模式；带宽上限为独立配额。
7. **并发/速率/带宽为单实例内存态**：重启后计数清零，与单实例 SQLite 边界一致。
8. **审计仅覆盖用户策略/状态/删除变更**：令牌轮换、站点设置未纳入。
9. **`quota_buckets.subject_type` 仅写 `user`**：未为 token / 匿名 IP 建账本。
10. **无崩溃租约回收**：进程异常退出时未结算的 `reserved` 会保留到周期结束。

## 7. 已知限制

- 次数为「计费拉取周期」近似值，不等于 CLI 的 `docker pull` 次数。
- 崩溃时未结算的 `reserved` 会保留在桶中，直到该周期结束；没有租约回收任务。
- 配额时区固定为服务端本地时区，未提供 `quota_timezone` 配置项与切换计划。
- 多实例共享数据库不受支持。
- 用户配额为显式值，不支持继承站点默认（见差异第 2 条）。

## 8. 验证

- `go test ./...`：全部通过（含 `db/quota_test.go`、`db/permissions_test.go`、`db/quota_admission_test.go`）。
- `go vet ./...` 通过；`npm run build`（含 `vue-tsc`）通过。
- 手工冒烟：本地起服务，验证迁移、登录、配额接口、权限接口、`PATCH /users/:id` + `PUT /users/:id/policy`、
  策略模拟、镜像规则 403、请求速率 429。
- 审查探针：第一轮 18 项、第二轮 12 项、第三轮 9 项均已全部通过（探针位于各轮交接目录，未入仓）。
