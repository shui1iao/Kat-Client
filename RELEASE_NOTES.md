# Kat-Client v0.2.51 (Windows Core v0.8.34)

彻底根治更新内核重启后误报 `CORE_MUTATION_UNCERTAIN` 与更新检查/下载误报「Kat 更新出口已变化」正式发布版（client sequence `1796049000`，继续内置现行 Windows Core v0.8.34 `core_sequence 1796038000`；配套 Linux Server v0.8.4 与 Kat-Manager v0.1.4）。

## 主要更新
- **彻底根治更新内核重启后误报「内核变更结果尚未确认（`CORE_MUTATION_UNCERTAIN`）」**：
  - 在 `supervisor.rs` 中将「正常进行中、尚未超时的内核变更（如开机/重启后的 `core.start`、TUN 恢复、出口同步）」与「真正超时未决的异常变更」从数据结构上明确分离；
  - 正常进行中的变更期间并发发起 `document.get` 将平滑等待原操作正常结束并返回最新文档，不再误触发 `CORE_MUTATION_UNCERTAIN` 锁定前端；真正超时未决的异常变更仍严格保持原安全门禁。
- **彻底消除软件更新处的「Kat 更新出口已变化，请重新检查；未自动切换出口」红字误报**：
  - 点击「下载更新」时直接使用当前最新有效出口快照下载已 Ed25519 验签的安装包（下载后继续做完整 SHA-256 校验），不再因检查更新后切过节点、改过配置或重启过内核而红字拒下；
  - 检查更新若恰好撞上开机/切节点导致的出口快照刷新，自动静默使用最新出口重查一次，且已验签成功的结果不再被事后出口变化覆盖为红字错误。

## 升级与兼容性
- 本次未变更 Windows Core（保持 `v0.8.34`）、Linux Server（保持 `v0.8.4`）与 Kat-Manager（保持 `v0.1.4`）。
- 本发布使用 Ed25519 密钥（`key_id 0afa646ee76f17d8`）完成 schema 1 + schema 2 离线包签与在线更新清单签名，不含 Authenticode 代码签名。
