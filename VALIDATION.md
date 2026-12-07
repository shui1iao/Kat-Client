# Kat-Client v0.2.57 (Windows Core v0.8.35) 验证

- 前端构建通过；前端回归 184 项通过、0 项失败（含 architecture-gate 与规则集查看回归）。几何门禁：4 种窗口尺寸 × 深浅两套主题 × 20 个子视图及全部弹窗/弹层（含规则集查看的搜索、二进制与截断状态），0 溢出、0 高度不符、0 控制台问题。
- Windows Core v0.8.35：`internal/route`、`internal/clientcore`、`internal/kernel` 包测试通过（含 resources.read 快照、截断上限、冷 mmap 与错误码）；`GOOS=windows GOARCH=amd64 CGO_ENABLED=0` 交叉编译，`CORE-BUILD.json` 源码指纹前 40 位注入 `BuildCommit`（sha256 `d6554eb3d7658f84206432268e5f514ba7d120aa30806e55de9112763699a7ff`）。
- 发布前由独立审查会话（GPT-6.2 Astra）完整审查内核接口、规则集查看界面与配色改动。
- Rust 库测试 278 项通过、1 项跳过；版本与宿主回归通过。全部 5 个 Windows x64 宿主程序交叉编译并内置 Windows Core v0.8.35。
- 界面验证在 Chromium 模拟宿主中完成，未在 Windows 实机上安装验收。安装包授权清单与在线更新清单使用 Ed25519（`0afa646ee76f17d8`）签名，并非 Authenticode 签名。
