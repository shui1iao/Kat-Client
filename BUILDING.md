# Kat-Client 0.3.0 / Windows Core 0.8.36

Client sequence `1797396000`，Core sequence `1797395000`。独立 Windows Core 与安装器使用同一 x64 成品，SHA-256 `38f28de13f0aac3248529ba74fcde9e1f26e916e822419f9951e7154f02f9848`。源码指纹按 `core/` 的精确成员排序计算，前 40 位是 BuildCommit，不是 Git 提交。

1. 安装 .NET 8 SDK（构建使用 8.0.428，运行时 8.0.34）、Python 3.9+、LLVM 19、Rust 1.99.1、cargo-xwin 及所需的 Windows SDK 和 MSVC CRT。平台为 Windows x64，自包含 WinUI 3。`app/src` 是旧版参考，不是生产运行时。宿主沿用历史目录 `app/src-tauri`，不使用 Tauri 构建或 Node。
2. 设 `KAT_UI_BUILD` 为新的私有绝对路径。将 `app/winui/Kat.Native.csproj` 声明的官方组件和传递包预还原到 `$KAT_UI_BUILD/nuget`，包含下载型 WinUI 组件；在 Linux 执行 `KAT_PORTABLE=false bash app/winui/publish-linux.sh`，保持 `merge-manifest.py` 可执行。输出在 `$KAT_UI_BUILD/publish/win-x64`，禁止复用开发版输出。未签名开发模式 `KAT_PORTABLE=true` 仅供开发，不得用作安装输入。
3. 依据 `app/src-tauri/scripts/INSTALLER-PACKAGING.md` 第 0–6 步先独立核对 WinUI 索引，再用 `desktop,winui-embedded` 构建桌面，其他程序只用 `desktop`。目标 `x86_64-pc-windows-msvc`，Rust flags `-C target-feature=+crt-static -C link-arg=/threads:2`。`Kat-Build-Support.tar.gz` 包含固定 NSIS 3.11-1 组件。运行安装器回归时将 `NSISDIR` 指向相同工具链解压后的 `usr/share/nsis`。
4. 两份安装授权清单由授权签发方独立签署，产品验证器核对所有角色后再封装 Setup。应用内更新清单还绑定最终 GitHub Release 和资产 ID。验签键 ID `0afa646ee76f17d8`，不是 Authenticode。签发私钥、实验密钥、用户数据均不随源码分发。

`SOURCE-MANIFEST.json` 排除自身和 `BUILD-IDENTITY.json` 避免循环。源码包含第三方许可；Kat 自研部分的权利说明见 `RIGHTS.md`。

在 `core/` 使用 Go 1.26.9，`GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/shui1iao/Kat/internal/kernel.Version=0.8.36 -X github.com/shui1iao/Kat/internal/clientcore.BuildCommit=fd9da947c8879edafc8f8e2972b02e066f093751" ./cmd/kat-client-core`。
