# Update Radar

TOS 自研组件：扫描已安装应用的镜像版本，与 Docker Hub / GHCR / Quay 对比发现可用更新，并可把事件转发到 Notify Hub。

## 功能

- 扫描多个根目录（默认 `/usr/local` 与 `/Volume1/@apps/DockerEngine/application`、`/Volume2/...`；可在页面配置自定义根）；
- 从已安装应用 `config.ini` + `docker-compose.yml` 提取镜像（registry/repo/tag/digest）；
- 查询 registry tags 并按版本号比较给出 `suggested_tag`（带 6 小时缓存，兼容代理环境变量）；
- 管理页（iframe）：扫描、检查更新、查看审计、查看发现历史、配置扫描根/Notify/自动检查；
- 事件转发：配置 `notify_url` 后仅对**新发现**的更新事件 POST 到 Notify Hub（可选 `X-Webhook-Token`），避免重复打扰；
- 发现历史：`history.json` 记录每条更新的 first_seen/last_seen/notified（最多 300 条），`GET /api/history` 查询；
- 摘要通知：`POST /api/notify` 将当前可用更新汇总为 `update-digest` 发送到 Notify Hub；
- 自动检查：`auto_check_minutes`（0=关闭）后台线程定期检查并只通知新更新。

## API（均需 Cookie + X-Csrf-Token）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/health` | `{ok, app, roots}` |
| GET | `/api/scan` | 本地扫描报告（apps/images/summary） |
| GET | `/api/updates` | registry 对比报告（updates/summary/new_updates/notified） |
| GET | `/api/history?limit=N` | 发现历史（first_seen/last_seen/notified） |
| GET | `/api/report` | Markdown 报告 |
| POST | `/api/notify` | 发送当前可用更新摘要到 Notify Hub（update-digest） |
| GET/POST | `/api/config` | roots / notify_url / webhook_token / auto_check_minutes |
| GET | `/api/audit?limit=N` | 审计记录（JSONL 2MB 轮转） |

## 运行时文件清单

| 路径 | 创建者 | 格式/上限 | 清理 |
|---|---|---|---|
| `/var/api/update-radar.sock` | systemd 服务 | Unix socket 0660 | 停止时删除 |
| `/usr/local/update-radar/data/config.json` | 服务 | JSON，≤64KB | 用户配置，保留 |
| `/usr/local/update-radar/data/history.json` | 服务 | JSON，≤256KB（最多 300 条） | 滚动保留 |
| `/usr/local/update-radar/data/registry_cache.json` | 服务 | JSON，≤2MB | 6h TTL 自动覆盖 |
| `/usr/local/update-radar/data/audit.log` | 服务 | JSONL，2MB 轮转（.log.1） | 轮转覆盖 |
| `/usr/local/update-radar/logs/` | 服务/平台 | 文本，≤100MB | 平台日志轮转 |

Shared Folder: None。

## 安装后

1. 打开应用（iframe）→ 查看扫描结果（默认根下若无可读应用可填自定义根）。
2. 点「检查更新」查询 registry。
3. 可选：在配置中把 Notify Hub 的 webhook 地址填入 `notify_url`。

## 许可

MIT（应用代码）；本应用不使用上游第三方应用代码。

Privacy Policy: https://github.com/yv-meng/tos-privacy
