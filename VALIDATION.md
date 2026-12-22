# Kat-Client v0.3.4 / Windows Core v0.8.39 · 发布验证与边界

- 对照 v0.3.3 审查了本机 TUN UDP 归属、系统调用统计、防火墙核对和 TCP 收尾诊断。测试候选与正式构建的业务源码相同。已核对安装结果为直接 JSON，首次安装及升级均走新校准入口，回滚不引入重试。
- Go 1.26.9，Linux 隔离网络：kernel、clientcore、procattr、outbound/group、cmd/kat-client-core、route 六包，727 项顶层测试通过。18 项条件跳过，其中跨端策略一致性已在完整树补跑通过。未运行外部 E2E、Interop、DirectSmoke。26 项定向竞态测试通过。Windows x64 六包测试程序编译通过，未在 Windows 执行。
- 344 项 Rust 宿主测试、188 项前端测试、17 项安装脚本测试通过。与真实 Go 内核的回环 2 项通过。共 3 项专用环境或故障注入测试未启用。切换版本号后另行验证显示版本。前端构建产物与 v0.3.3 相同。
- Windows x64 两阶段交叉构建通过，六个角色的哈希和安装辅助程序内的五项绑定均已核对。Core SHA-256：`4db026b4aa905c3231911afc18dc3ec11ab352cb8886894b838200851ef7ad41`。
- 未实测 Windows 覆盖安装、实际 OTA、原生防火墙策略或虚拟化/NAT 网络的进程归属。防火墙诊断只报告配置匹配情况，不证明网络可达。更新清单使用 Ed25519 签名，不是 Authenticode。
