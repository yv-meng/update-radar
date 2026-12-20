# Update Radar — 应用契约

- app_id: `update-radar`；类型：Deb（iframe，`.sock`）；版本：1.0.1。
- 端口/上游：无（不依赖任何上游应用；纯本地扫描 + 出站 registry API）。
- 认证：平台 `Cookie` + `X-Csrf-Token`（缺失 401）。
- 权限：只读扫描配置的根目录（默认 `/usr/local`、`/Volume*/@apps/DockerEngine/application`）；仅写自身 data/logs 与 `/var/api` socket。
- 网络：仅出站 HTTPS 访问 hub.docker.com / ghcr.io / quay.io（查询 tag），可选向 Notify Hub 转发事件。
- 首次运行：`DATA_DIR=/usr/local/update-radar/data`。
