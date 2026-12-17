# 清羽镜像 · Registry

<p align="center">
  <strong>自托管 · 多源镜像加速 · 多用户管理后台</strong>
</p>

<p align="center">
  <a href="https://github.com/qingyu-org/Registry/blob/main/README.en.md">English</a> ·
  <a href="https://github.com/qingyu-org/Registry">GitHub 仓库</a> ·
  <a href="https://registry.liiiu.cn/">在线示例</a>
</p>

<p align="center">
  <a href="https://github.com/qingyu-org/Registry/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/qingyu-org/Registry?style=flat-square&logo=github"></a>
  <a href="https://github.com/qingyu-org/Registry/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/qingyu-org/Registry?style=flat-square"></a>
  <a href="https://github.com/qingyu-org/Registry/blob/main/LICENSE"><img alt="License" src="https://img.shields.io/github/license/qingyu-org/Registry?style=flat-square"></a>
  <a href="https://github.com/qingyu-org/Registry/pkgs/container/registry"><img alt="GHCR" src="https://img.shields.io/badge/ghcr.io-qingyu--org%2Fregistry-2496ED?style=flat-square&logo=docker&logoColor=white"></a>
  <img alt="Go" src="https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white">
  <img alt="Vue" src="https://img.shields.io/badge/Vue-3-4FC08D?style=flat-square&logo=vuedotjs&logoColor=white">
</p>

---

## 项目简介

**清羽镜像 Registry** 是一个自托管的 Docker 镜像加速服务，基于 [sky22333/hubproxy](https://github.com/sky22333/hubproxy) 二次开发。

在保留原版 Registry API v2 代理、离线镜像打包、镜像搜索等能力的基础上，补齐了面向**自用 / 小团队内部分发**场景所需的账号体系、访问令牌、配额与权限、拉取统计与站点可配置能力。

> 感谢原作者 [sky22333](https://github.com/sky22333) 的开源工作。若只需要轻量单机加速、不需要多用户后台，可直接使用原版。

在线示例：<https://registry.liiiu.cn/>

---

## 核心特性

### 镜像加速

- 完整 Registry API v2 代理，支持 Manifest / Blob 流式传输与缓存
- 多上游 Registry：Docker Hub、ghcr.io、gcr.io、quay.io、registry.k8s.io、registry.gitlab.com
- 离线镜像 `tar` 打包下载
- 镜像搜索（网页 + API）
- 统一的 `config.toml` + 环境变量配置

### 多用户与访问令牌

- 管理员 / 普通用户双控制台，侧栏一键切换
- 默认管理员 `admin`，**首次登录强制修改密码**
- 默认关闭表单注册，可按需开启注册与邮箱验证码
- 每个用户一枚 **8 位访问令牌**，全局唯一、重置后旧令牌立即失效且不再复用
- 拉取路径：`docker pull 域名/令牌/镜像:标签`
- 支持 `registry-mirrors`：`https://域名/令牌`
- 用户 IP 白名单：留空不限制，配置后仅白名单内 IP 可使用该令牌

### 配额与权限

- 按用户设置**每日 / 每月拉取次数**（0 表示不限制）
- **每日 / 每月流量**上限，按客户端实际交付字节计量（分块预占，超额拒绝）
- **并发传输上限**、**请求速率与突发**、**用户共享带宽上限**
- **账号有效期**与**账号停用**：停用后登录、会话与令牌立即失效，过期后仅可只读查看
- **令牌有效期**：到期后令牌自动失效
- **上游 Registry 权限**：全部已启用源 / 仅白名单 / 全部禁止
- **镜像范围规则**：`allow` / `deny` + `*`（段内）与 `**`（整段）通配，同层拒绝优先
- **管理员 IP 边界**：与用户个人 IP 白名单取交集，个人白名单不能放宽管理员限制
- **配额豁免**：可对指定用户跳过限额，仍记录用量
- 管理后台统一配置配额与权限，用户控制台可查看额度与“我的权限”并自查访问

### 拉取统计

- Manifest 只跟踪不计次
- 任意一层 Blob 成功 → 计 **1 次**完整拉取
- 再次 Manifest → 开启新一轮（连续两次拉同一镜像计 2 次）
- 纯 Manifest 探测超时自动清理
- 数据大屏：拉取次数、流量、独立 IP、趋势与 Top 榜单
- 拉取记录 / 镜像统计 / IP 分析，支持时间范围、多条件筛选与分页
- 离线镜像下载同样接入账号权限与配额（可在功能开关中关闭匿名下载）

### 站点与认证扩展

- 站点名称、标语、HTML 公告弹窗
- ICP / 公安备案号（留空不显示，链接自动生成）
- 通用 OAuth2.0 登录 / 注册 / 绑定
- SMTP 配置与测试发信

### 安全加固

- 密码 bcrypt 哈希，会话令牌仅存哈希
- 登录 IP / 用户名双维度节流
- 默认密码未修改前限制业务 API
- 安全响应头，Cookie HttpOnly / SameSite
- 浏览器访问 `/令牌` 路径返回 404 JSON，降低索引泄露风险
- 全局限流、IP 黑白名单、仓库访问控制

---

## 快速开始

### Docker 部署（推荐）

镜像发布在 GitHub Container Registry：`ghcr.io/qingyu-org/registry`（当前版本 `1.6.0`，历史标签见 [Releases](https://github.com/qingyu-org/Registry/releases)）

```bash
docker run -d \
  --name registry \
  -p 5000:5000 \
  -v ./data:/app/data \
  -v ./src/config.toml:/app/config.toml:ro \
  --restart always \
  ghcr.io/qingyu-org/registry:latest
```

### Docker Compose

```bash
docker compose up -d
```

### 验证

```bash
curl http://127.0.0.1:5000/ready
```

### 本地开发

```bash
# 后端
cd src
export CONFIG_PATH=./config.toml   # Windows: $env:CONFIG_PATH="./config.toml"
go run .

# 前端（可选，热更新）
cd web
npm ci
npm run dev
```

- 前台：`http://127.0.0.1:5000/`
- 管理后台：`http://127.0.0.1:5000/admin`
- 默认账号：`admin` / `admin12346`（登录后请立即改密）
- SQLite 数据：`src/data/hubproxy.db`（可通过 `databasePath` 配置）

### 生产构建

```bash
cd web && npm ci && npm run build   # 产物写入 src/dist
cd ../src && go build -o hubproxy .
```

---

## 使用示例

以下以示例站点 `registry.liiiu.cn` 为例，请替换为你自己的域名；`TOKEN` 为用户控制台中的 8 位令牌。

### 显式路径拉取（推荐）

```bash
# Docker Hub 官方镜像
docker pull registry.liiiu.cn/TOKEN/nginx:latest

# Docker Hub 用户镜像
docker pull registry.liiiu.cn/TOKEN/library/nginx:latest

# GHCR
docker pull registry.liiiu.cn/TOKEN/ghcr.io/owner/app:tag

# Kubernetes
docker pull registry.liiiu.cn/TOKEN/registry.k8s.io/pause:3.9

# GitLab
docker pull registry.liiiu.cn/TOKEN/registry.gitlab.com/group/project:tag
```

### registry-mirrors（带令牌路径）

```json
{
  "registry-mirrors": ["https://registry.liiiu.cn/TOKEN"]
}
```

之后可直接：

```bash
docker pull nginx:latest
```

> 请勿在浏览器中打开 `/TOKEN` 路径；该路径仅用于 Docker 客户端，网页访问会返回 404。

---

## 配置说明

| 项 | 说明 |
|---|---|
| `src/config.toml` | 服务端口、上游 Registry、缓存等基础配置 |
| `server.databasePath` | SQLite 路径（用户、会话、统计、动态设置） |
| 管理后台 → 系统设置 | 站点信息、注册策略、OAuth2、SMTP、公告 |
| 管理后台 → 功能开关 | 加速路径与各 Registry 开关 |
| 管理后台 → 安全限流 | 全局限流、黑白名单、拉取会话规则 |
| 管理后台 → 用户管理 | 角色、启停与有效期、配额、Registry/镜像/IP 范围、令牌期限 |

动态配置写入 SQLite，多数项**热更新**，无需重启。

---

## 目录结构

```
Registry/
├── src/                 # Go 后端（embed 前端 dist）
│   ├── config.toml
│   ├── config/          # 配置加载与默认值
│   ├── db/              # SQLite：用户、令牌、统计、设置
│   ├── handlers/        # 代理、管理 API、OAuth、邮件
│   ├── utils/           # 限流、缓存、访问控制
│   └── dist/            # 前端构建产物
├── web/                 # Vue 3 + Vite 前台与管理控制台
├── docs/                # 文档站点
├── packaging/           # deb / rpm / apk 打包配置
├── .github/workflows/   # CI 与发布流水线
├── Dockerfile           # 源码完整构建
├── Dockerfile.runtime   # 发布用运行时镜像
└── docker-compose.yml
```

---

## 版本发布

发布由 GitHub Actions 手工触发（`.github/workflows/publish.yml`），输入版本号（例如 `v1.6.0`）后会自动完成：

1. 构建前端并编译 Linux `amd64` / `arm64` 二进制
2. 生成 `.tar.gz` 与 `.deb` / `.rpm` / `.apk` 安装包
3. 推送多架构镜像 `ghcr.io/qingyu-org/registry:<版本>` 与 `:latest`
4. 创建对应版本的 GitHub Release

---

## 与上游的关系

```
sky22333/hubproxy（原版）
        │
        │  代理核心、配置模型、部署方式
        ▼
qingyu-org/Registry（本项目）
        │
        ├── 多用户 / 访问令牌 / 配额与权限
        ├── 管理后台与数据统计
        ├── 站点可配置 / OAuth2 / SMTP
        └── 安全与会话策略增强
```

上游更新时，请优先关注代理核心与配置兼容；后台相关模块为本仓库独立扩展。

---

## 免责声明

- 本程序仅供学习与自用交流，请勿用于非法用途
- 使用须遵守当地法律法规及上游服务条款
- 作者不对使用者的任何行为承担责任
- 公开部署请自行做好 HTTPS、防火墙与账号安全

---

## 致谢

- 原项目：[sky22333/hubproxy](https://github.com/sky22333/hubproxy)
- 本项目：[qingyu-org/Registry](https://github.com/qingyu-org/Registry)

**如果这个项目对你有帮助，欢迎点一个 Star。**
