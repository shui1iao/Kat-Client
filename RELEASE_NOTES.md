# Kat-Client v0.2.50 (Windows Core v0.8.34)

全站原生统一 `<Select>` 下拉组件重构、彻底移除原生 `<select>` 劫持补丁及订阅下载瞬态 503 自动重试正式发布版（client sequence `1796039000`，内置 Windows Core v0.8.34 `core_sequence 1796038000`；配套 Linux Server v0.8.4 与 Kat-Manager v0.1.4）。

## 主要更新
- **全站下拉框彻底原生化重构，根治原生下拉框与自定义弹窗打架闪跳**：
  - 在 `ui.tsx` 实现一等原生共享 `<Select>`（`role="combobox"` + 毛玻璃 `listbox` 浮层），将全站全部 25 处 `<select>`（添加规则「位置」/ 策略 / 匹配字段、节点编辑、策略组编辑、连接筛选、DNS 查询、配置日志级别、设置页与路由数据库周期等）100% 统一替换为 `<Select>`；
  - 彻底删除 `SelectPopover.tsx` 全局鼠标劫持补丁，DOM 中零浏览器原生 `<select>`，物理上杜绝 WebView2 在任何弹窗或 `<label>` 区域弹出系统原生下拉框或来回跳动；
  - 统一 `useDismissablePopup` 对关联 `<label>` 的防回弹切换，并合并去重 `RuleEditor` 中重复的「位置」表单片段。
- **订阅与规则集下载支持上游瞬态 502/503/504 自动短退避重试**：
  - Go 内核 `fetchFull` 遇到 GitHub/CDN 瞬态 502/503/504 自动短间隔重试最多 2 次（配合已有的旧缓存回退），大幅提升订阅与规则集更新成功率。

## 升级与兼容性
- `windows-core-v0.8.34` 保持 `gui_compatibility` 为 `>=0.2.34, <0.3.0`，已安装 v0.2.34–v0.2.49 的客户端可直接在应用内在线升级，也可通过 `Kat-Setup-x64.exe` 整包覆盖升级。
- 本发布使用 Ed25519 密钥（`key_id 0afa646ee76f17d8`）完成 schema 1 + schema 2 离线包签与在线更新清单签名，不含 Authenticode 代码签名。
