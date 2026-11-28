# Kat Windows Client Core v0.8.25

Windows Client Core 独立发布版（`core_sequence 1795878000`，`gui_compatibility >=0.2.34, <0.3.0`；配套 Kat-Client v0.2.40，Linux Server 保持最新 v0.8.4）。

## 主要更新
- **修复 `DialHTTPDirect` 永久连接泄漏**：保存并在 `directDialConn.Close()` 时无竞态注销 `fctx` 与 `g.clientLife` 的 `context.AfterFunc`，彻底解决走系统代理的普通 HTTP 请求结束后 `ss.tcpConn`、`68 KiB` `bufio.Reader`、AES-GCM AEAD 与 `flow` 长期滞留 Go 堆导致内存随运行时间持续上涨的问题。
- **连接与缓冲内存深度回收**：
  - `outbound/ss/tcp.go` 读出错时同步清空 `c.br`（`68 KiB`），并补充非阻塞 `Close()` 释放空闲读写缓冲（不影响半关闭 `CloseWrite`）；
  - `clientcore/http.go` 为 `httpBridge` 上游传输配置 `MaxIdleConns: 16`、`MaxIdleConnsPerHost: 4` 与 `IdleConnTimeout: 30s`；
  - `procattr` 为高频 UDP 源端口的 `unknown`/`denied` 进程归属结果增加 `150ms` 短暂负缓存（调用方未取消上下文时），大幅降低阻塞式 `GetExtendedUdpTable` 频率与 OS 线程膨胀。
- **12 小时实时速率历史持久化**：新增只读并发 IPC `traffic.speed_history` 与独立私有持久化文件 `speed-history.json`（近 5 分钟 1 秒细粒度 + 近 12 小时 30 秒聚合桶），停机/休眠按真实最后采样时间封口落盘，不污染 `traffic-history.json` 与 64 KiB handover 校验。
- **内存口径对齐与只读堆摘要诊断**：Windows 侧 `runtime.memory_bytes` 对齐 Windows 任务管理器与 Linux `VmRSS` 工作集口径（`working_set_bytes`），`memory_breakdown` 保留 `private_bytes`、`working_set_bytes` 及 Go 元数据细分；新增按需只读脱敏 `diagnostics.heap_top` 堆调用栈摘要。
