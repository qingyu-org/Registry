# Qingyu Mirror · Registry

<p align="center">
  <strong>Self-hosted · Multi-registry mirror acceleration · Multi-user admin console</strong>
</p>

<p align="center">
  <a href="https://github.com/qingyu-org/Registry/blob/main/README.md">中文</a> ·
  <a href="https://github.com/qingyu-org/Registry">GitHub</a> ·
  <a href="https://registry.liiiu.cn/">Live Demo</a>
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

## Overview

**Qingyu Mirror Registry** is a self-hosted Docker registry mirror, forked and extended from [sky22333/hubproxy](https://github.com/sky22333/hubproxy).

It keeps the original Registry API v2 proxy, offline image bundling and image search, and adds the account system, access tokens, quotas and permissions, pull statistics and site configuration needed for personal use and small-team internal distribution.

> Thanks to [sky22333](https://github.com/sky22333) for the original open-source work. If you only need a lightweight single-node mirror without a multi-user console, use the upstream project directly.

Live demo: <https://registry.liiiu.cn/>

---

## Features

### Mirror acceleration

- Full Registry API v2 proxy with streaming and caching for manifests and blobs
- Multiple upstream registries: Docker Hub, ghcr.io, gcr.io, quay.io, registry.k8s.io, registry.gitlab.com
- Offline image `tar` bundling
- Image search (web UI + API)
- Unified `config.toml` plus environment variable configuration

### Multi-user and access tokens

- Separate admin and user consoles, switchable from the sidebar
- Default admin account `admin`, with a **mandatory password change on first login**
- Form registration is disabled by default and can be enabled with email verification
- Each user gets one **8-character access token**, globally unique; resetting it revokes the old token permanently
- Pull path: `docker pull domain/token/image:tag`
- `registry-mirrors` support: `https://domain/token`
- Per-user IP allowlist: empty means unrestricted, otherwise only listed IPs may use the token

### Quotas and permissions

- Per-user **daily / monthly pull counts** (0 means unlimited)
- **Daily / monthly traffic** limits metered on bytes actually delivered to the client
- **Concurrent transfer limit**, **request rate and burst**, **shared per-user bandwidth cap**
- **Account expiry** and **account suspension**: a suspended account loses sign-in, sessions and tokens immediately; an expired account is read-only
- **Token expiry**: tokens stop working automatically after their expiry
- **Upstream registry permissions**: all enabled registries / allowlist only / deny all
- **Repository rules**: `allow` / `deny` with `*` (inside a segment) and `**` (whole segments); deny wins in a layer
- **Administrator IP boundary**: intersected with the user's personal IP allowlist, which can only narrow it
- **Quota exemption**: skip limits for a user while still recording usage
- One place in the admin console for quotas and permissions, plus a "My permissions" page and access check in the user console

### Pull statistics

- Manifests are tracked but not counted
- A successful blob layer counts as **one** complete pull
- A new manifest starts a new cycle (pulling the same image twice counts twice)
- Manifest-only probes are cleaned up on timeout
- Dashboard with pull counts, traffic, unique IPs, trends and top lists
- Pull records, image stats and IP analytics with time ranges, multi-condition filters and paging
- Offline image downloads also use the same account permissions and quota, with anonymous downloads configurable in the feature toggles

### Site and authentication extensions

- Site name, tagline and HTML announcement modal
- ICP and public security filing numbers (hidden when empty, links generated automatically)
- Generic OAuth2.0 login, registration and binding
- SMTP configuration with test email

### Security hardening

- Passwords and session tokens are stored as hashes only
- Login throttling by both IP and username
- Business APIs are restricted until the default password is changed
- Security response headers, HttpOnly / SameSite cookies
- Browser requests to `/token` paths return a 404 JSON response to reduce indexing leaks
- Global rate limiting, IP allow/deny lists and repository access control

---

## Quick Start

### Docker (recommended)

Images are published to GitHub Container Registry as `ghcr.io/qingyu-org/registry` (current version `1.6.0`; older tags are listed in [Releases](https://github.com/qingyu-org/Registry/releases)):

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

### Verify

```bash
curl http://127.0.0.1:5000/ready
```

### Local development

```bash
# Backend
cd src
export CONFIG_PATH=./config.toml   # Windows: $env:CONFIG_PATH="./config.toml"
go run .

# Frontend (optional, hot reload)
cd web
npm ci
npm run dev
```

- Web UI: `http://127.0.0.1:5000/`
- Admin console: `http://127.0.0.1:5000/admin`
- Default account: `admin` / `admin12346` (change it right after signing in)
- SQLite database: `src/data/hubproxy.db` (configurable via `databasePath`)

### Production build

```bash
cd web && npm ci && npm run build   # output goes to src/dist
cd ../src && go build -o hubproxy .
```

---

## Usage

The examples below use the demo host `registry.liiiu.cn`; replace it with your own domain. `TOKEN` is the 8-character token from the user console.

### Explicit pull path (recommended)

```bash
# Docker Hub official images
docker pull registry.liiiu.cn/TOKEN/nginx:latest

# Docker Hub user images
docker pull registry.liiiu.cn/TOKEN/library/nginx:latest

# GHCR
docker pull registry.liiiu.cn/TOKEN/ghcr.io/owner/app:tag

# Kubernetes
docker pull registry.liiiu.cn/TOKEN/registry.k8s.io/pause:3.9

# GitLab
docker pull registry.liiiu.cn/TOKEN/registry.gitlab.com/group/project:tag
```

### registry-mirrors (with token path)

```json
{
  "registry-mirrors": ["https://registry.liiiu.cn/TOKEN"]
}
```

Then pull directly:

```bash
docker pull nginx:latest
```

> Do not open the `/TOKEN` path in a browser. It is meant for the Docker client only and returns 404 to web requests.

---

## Configuration

| Item | Description |
|---|---|
| `src/config.toml` | Port, upstream registries, cache and other base settings |
| `server.databasePath` | SQLite path (users, sessions, statistics, dynamic settings) |
| Admin console → Site settings | Site info, registration policy, OAuth2, SMTP, announcements |
| Admin console → Features | Acceleration paths and per-registry toggles |
| Admin console → Security | Global rate limits, allow/deny lists, pull session rules |
| Admin console → Users | Role, status and expiry, quotas, registry/repository/IP scope, token expiry |

Dynamic settings are stored in SQLite and most of them apply **without a restart**.

---

## Project layout

```
Registry/
├── src/                 # Go backend (embeds the frontend dist)
│   ├── config.toml
│   ├── config/          # Config loading and defaults
│   ├── db/              # SQLite: users, tokens, stats, settings
│   ├── handlers/        # Proxy, admin API, OAuth, email
│   ├── utils/           # Rate limiting, cache, access control
│   └── dist/            # Frontend build output
├── web/                 # Vue 3 + Vite web UI and admin console
├── docs/                # Documentation site
├── packaging/           # deb / rpm / apk packaging config
├── .github/workflows/   # CI and release pipelines
├── Dockerfile           # Full build from source
├── Dockerfile.runtime   # Runtime image used for releases
└── docker-compose.yml
```

---

## Releases

Releases are triggered manually from GitHub Actions (`.github/workflows/publish.yml`). Provide a version such as `v1.6.0` and the workflow will:

1. Build the frontend and compile Linux `amd64` / `arm64` binaries
2. Produce `.tar.gz` archives and `.deb` / `.rpm` / `.apk` packages
3. Push the multi-arch image `ghcr.io/qingyu-org/registry:<version>` and `:latest`
4. Create a GitHub Release for that version

---

## Relationship to upstream

```
sky22333/hubproxy (upstream)
        │
        │  proxy core, config model, deployment
        ▼
qingyu-org/Registry (this project)
        │
        ├── multi-user / access tokens / quotas and permissions
        ├── admin console and statistics
        ├── configurable site / OAuth2 / SMTP
        └── security and pull session hardening
```

When upstream changes, focus on the proxy core and config compatibility; the console modules are maintained independently here.

---

## Disclaimer

- This project is for learning and personal use only; do not use it for illegal purposes
- You must comply with local laws and the upstream terms of service
- The author is not responsible for any actions taken by users
- For public deployments, set up HTTPS, a firewall and account security yourself

---

## Acknowledgements

- Upstream: [sky22333/hubproxy](https://github.com/sky22333/hubproxy)
- This project: [qingyu-org/Registry](https://github.com/qingyu-org/Registry)

**If this project helps you, a Star is appreciated.**
