# Kat Windows Client Core v0.8.26

Windows Client Core 独立发布版（`core_sequence 1795888000`，`gui_compatibility >=0.2.34, <0.3.0`；配套 Kat-Client v0.2.41，Linux Server 保持最新 v0.8.4）。

## 主要更新
- **连接建连阶段耗时统计（`dns_ms` / `dial_ms` / `handshake_ms`）**：在直连、Shadowsocks、Trojan、SOCKS5 与 AnyTLS 出站建连链路中注入无锁阶段观测器，精确采集并向连接详情接口暴露 DNS 解析、TCP 拨号与 TLS/协议握手三段耗时（毫秒），供前端连接时间线与慢连接排查展示。
- **允许局域网共享（`allow_lan`）与可选混合端口（`mixed_port`）**：
  - 支持在配置中开启 `allow_lan` 将本地代理监听地址切换为 `0.0.0.0`（保留回环内部通信安全边界），同时支持独立可选的 `mixed_port` 单端口首字节嗅探（自动区分 SOCKS5 与 HTTP/CONNECT 代理请求）；
  - 热重载监听地址/端口变更采用先绑后切的无死锁重载机制，新端口绑定失败时自动回滚至原监听器并保持既有连接与服务不中断。
- **TUN 路由排除网段（`route_exclude_address`）与 WAL 崩溃恢复剪枝**：
  - 新增基于 IPv4/IPv6 前缀减法的 TUN 排除网段路由计算，自动绕过用户指定的内网、VPN 或 WSL 网段，同时严格保护 Kat 自用 TUN 与 FakeIP 保留网段不被误删或劫持；
  - 支持 TUN 运行期多次动态热更新排除网段，并对 WAL 恢复日志中已清理的历史路由条目执行安全剪枝，确保异常退出后重启可精确还原系统路由表。
- **加密 DNS（DoT `tls://`）与上游遵循分流规则（`respect_rules`）**：
  - 原生支持标准 DNS-over-TLS（`tls://host[:853]`）上游解析，兼容 TLS SNI 与证书校验；
  - 支持配置上游 DNS 遵循分流规则（`respect_rules`）经由代理出站查询，并在内核路由与 DNS 解析链路内建立严格防自环保护，避免上游域名解析形成递归死循环。
