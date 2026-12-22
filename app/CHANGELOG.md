## 1.0.2
- Rectified per review comments: create service group and user in postinst so the service starts on a clean install.

# Update Radar CHANGELOG

## 1.0.1 (2026-12-20)

- feat: discovery history (`history.json`, first_seen/last_seen/notified, max 300) + `GET /api/history`
- feat: notify only newly discovered updates (no repeated alerts per check); digest `POST /api/notify` (`update-digest`)
- feat: `auto_check_minutes` background scheduler (0=off) with `auto_check` audit
- feat: config/UI support notify_url/webhook_token/auto_check_minutes/history table/digest button


## 1.0.0 (2026-12-19)

- 初始版本：本地扫描已装应用镜像 + registry 更新对比 + 审计 + 自定义扫描根 + Notify Hub 事件转发。
