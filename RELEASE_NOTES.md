# Kat-Client v0.2.40 (Windows Core v0.8.25)

内存泄漏根治、内存口径对齐、首页实时速率真实时间轴与 12 小时持久化、界面细节精简正式发布版（client sequence `1795879000`，内置 Windows Core v0.8.25 `core_sequence 1795878000`；配套 Linux Server v0.8.4 与 Kat-Manager v0.1.4）。

## 本版更新

### 1. 根治内存随运行时间持续上涨问题（Windows Core v0.8.25）
- **修复 `DialHTTPDirect` 永久连接泄漏**：保存并在 `directDialConn.Close()` 时无竞态注销 `fctx` 与 `g.clientLife` 的 `context.AfterFunc` 监听，彻底解决走系统代理的普通 HTTP 请求结束后 `ss.tcpConn`、`68 KiB` `bufio.Reader`、AES-GCM AEAD 与 `flow` 被永久钉死在 Go 堆里无法回收的问题（附弱指针 GC 回归单测）。
- **连接缓冲与高频 UDP 查询减负**：
  - `outbound/ss/tcp.go` 读出错时同步清空 `c.br`（`68 KiB`），并新增非阻塞 `Close()` 立即释放空闲读写缓冲（不影响 TCP 半关闭 `CloseWrite`）；
  - `clientcore/http.go` 为 `httpBridge` 上游连接池配置 `MaxIdleConns: 16`、`MaxIdleConnsPerHost: 4` 与 `IdleConnTimeout: 30s`；
  - `procattr` 为高频 UDP 源端口的 `unknown`/`denied` 归属查询增加 `150ms` 短暂负缓存，避免每秒数万次重复阻塞调用 `GetExtendedUdpTable` 与 OS 线程膨胀。
- **内存显示口径对齐任务管理器 & 诊断增强**：Windows 侧 `runtime.memory_bytes` 对齐 Windows 任务管理器与 Linux `VmRSS` 工作集口径（`working_set_bytes`），`memory_breakdown` 继续保留 `private_bytes`、`working_set_bytes` 及 Go 元数据细分；新增按需只读脱敏 `diagnostics.heap_top` 堆调用栈摘要。

### 2. 首页「实时速率」5 分钟 / 1 小时 / 12 小时真实时间轴与 12 小时持久化
- **Windows Core 12 小时速率持久化**：新增只读并发 IPC `traffic.speed_history` 及独立私有文件 `speed-history.json`，每秒维护近 5 分钟细粒度序列并每 30 秒封口近 12 小时聚合桶（停机/休眠按真实最后采样时间封口落盘，不影响 `traffic-history.json` 与 64 KiB handover 校验）。
- **前端真实时间窗映射**：`SpeedChart` 改为按 `[now - 5m/1h/12h, now]` 固定时间窗口分槽绘制，左侧历史无数据区间真实留空、已有数据靠右定位；限制最小槽宽防止宽屏断齿，悬停提示在 30 秒槽下自动带秒显示，启动、重连、托盘唤醒与切档自动同步内核历史。

### 3. 策略组与顶栏界面精简优化
- **策略组短名与 `›` 间距对称**：去掉短策略组名（如 `US`、`HK`、`JP`）的 `min-width: 2.5em` 强制撑宽并将 `›` 独立为分隔符，使短名左右间距完全对称且窄屏不被压扁，同时对较长中间策略组名（≥ 5 字符）保留省略保底宽度。
- **全页顶栏精简**：所有页面顶部标题栏只保留页面标题与窗口控制按钮，移除标题旁的副信息（`meta`）与关联死代码。

## 升级与边界说明
- `windows-core-v0.8.25` 保持 `gui_compatibility` 为 `>=0.2.34, <0.3.0`，已安装 v0.2.34–v0.2.39 的客户端可直接在应用内在线升级，也可通过 `Kat-Setup-x64.exe` 整包覆盖升级。
- Ed25519 签名为产品包与在线更新身份验证（`key_id 0afa646ee76f17d8`），非 Windows Authenticode 代码签名。Kat 自研代码 source-available、保留所有权利（非 MIT）；第三方原许可保留，见 `RIGHTS.md`。
