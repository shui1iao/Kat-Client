# Kat-Client v0.3.3 / Windows Core v0.8.38 · 发布验证与边界

- 对照 v0.3.2 审查了 TUN UDP 归属、应用端断连、排空超时、Smart 重载及趋势持久化。确认构建使用 Go 1.26.9，非客户端模式的诊断回调原本即为空操作。候选与审查版的业务源码一致。
- Linux 隔离回环环境：kernel、clientcore、procattr、outbound/group、cmd/kat-client-core、route 六包共 1,392 项测试及子测试通过。初跑条件跳过 18 项，其中跨端授权策略一致性已在完整树补跑通过。其余为未提供的外部资源、大型数据集、子进程入口等。未运行外部 E2E、Interop、DirectSmoke。针对性竞态检查 10 项（含子项）通过。六包 Windows amd64 测试可执行文件编译通过，未在 Windows 执行。
- 宿主及前端：188 项前端测试、340 项 Rust 测试、17 项安装脚本测试通过，另有 2 项专用 Rust 测试忽略。与同源 Go 内核的真实回环 2 项通过，1 项显式故障注入未启用。前端构建结果与 v0.3.2 一致。
- Windows x64 两阶段交叉构建通过，安装辅助程序绑定最终组件哈希。Core SHA-256：`facdb62c1f46116365f72562ed9ed118b8980778ebca700c9c7dcf8f40dd9b21`。
- 未在 Windows 实机覆盖安装、执行 OTA 或验证用户的具体网络环境。内存趋势是尽力保存的诊断缓存，不保证在系统时间异常或磁盘故障时保留全部样本。更新使用 Ed25519 清单签名，不是 Authenticode。
