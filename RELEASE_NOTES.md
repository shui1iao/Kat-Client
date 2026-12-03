# Kat-Client v0.2.54 (Windows Core v0.8.34)

修复策略组编辑弹窗「成员与权重」表列宽分配与权重重复标签暴露的正式发布版（client sequence `1796079000`，继续内置现行 Windows Core v0.8.34 `core_sequence 1796038000`；配套 Linux Server v0.8.4 与 Kat-Manager v0.1.4）。

## 主要更新
- **修复策略组编辑弹窗权重列重复标签暴露问题**：
  - 将 `pages.css` 中权重列无障碍标签的视觉隐藏选择器从旧的 `> span` 同步更新为 `> :is(label, span)`，与 `<Field>` 实际渲染的 `<label>` 匹配，恢复干净紧凑的单行权重输入框并保留无障碍支持。
- **优化策略组成员表格列宽比例与视觉对齐**：
  - 重新按比例分配「成员 / 来源 / 权重 / 操作」列宽（消除「来源」列左侧大片留白），固定权重输入框为紧凑 `84px` 并与表头居中对齐，窄屏容器自动收紧防止溢出。

## 升级与兼容性
- 本次未变更 Windows Core（保持 `v0.8.34`）、Linux Server（保持 `v0.8.4`）与 Kat-Manager（保持 `v0.1.4`）。
- 本发布使用 Ed25519 密钥（`key_id 0afa646ee76f17d8`）完成 schema 1 + schema 2 离线包签与在线更新清单签名，不含 Authenticode 代码签名。
