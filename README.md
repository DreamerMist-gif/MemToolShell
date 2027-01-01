# MemToolShell

**中文** | [English](#english)

零第三方依赖的轻量级 Windows 指针链扫描与配置管理工具（纯 C11 + Win32 API，MinGW-W64 静态编译）。

> 📖 **图文使用教程**：[`使用教程.html`](使用教程.html) —— 单文件网页（截图内嵌，离线可看），双击用任意浏览器打开即可，无需 Markdown 阅读器。

## 功能特性

- **进程筛选与自动提权**：启动时自动检测并请求管理员权限（带 `--no-elevate` 防循环）；支持类似 CE 的实时搜索、`仅显示有窗口程序` 过滤，以及 32/64 位自动识别。
- **动态数值扫描**：支持 `int32` / `float` / `double` 首次扫描、二次过滤与重置；扫描列表每 500 ms **原地动态刷新**数值，并提供 **`写入选中`** 直接修改动态地址以快速辨别假数值/显示副本。
- **后台多线程指针回溯与硬盘分片**：
  - 后台 `CreateThread` 执行 BFS 回溯，界面不卡顿，支持实时进度显示与 **`取消回溯`**；
  - 默认勾选 **`仅4字节对齐偏移`**，并对系统/运行库 DLL 单独限额，避免提前打断深层回溯；
  - 内存满 50,000 条自动落盘至 `ptr_cache\chunk_XXXX.ptrc`（二进制分片），支持 **`上一页` / `下一页`** 分页浏览、懒渲染（超过 500 条默认隐藏并提供 **`列出本页全部`**）；
  - **`保存 .ptr`** 自动将多分片合并打包为单个二进制 `.ptr` 文件；**`加载 .ptr 取交集`** 流式校验（兼容旧版文本 `.ptr`），内置开放寻址指针缓存加速重复读取。
  - **`预留空间` 上限（MB，默认 1024 即约 1GB）**：指针链总量不再按条数写死，而是按「预留空间 ÷ 每条落盘记录大小」换算，缓存分片、交集结果与保存总量都不会超出该上限，避免盲目调高导致写满磁盘；点击 **`确认`** 生效并持久化到 exe 同目录 `space_limit.txt`，超出磁盘剩余空间的输入会被拒绝，并提醒建议不要多于磁盘剩余空间的三分之一。
- **持久化配置与直达操作**：
  - 内置零依赖 UTF-8 JSON 读写（固定保存在 exe 同目录 `entries.json`，避免管理员提权后 `System32` 工作目录问题，同时兼容读取旧版 `entries.txt`）；
  - 支持添加、**`重命名`**、删除、单次写入与定时锁定，任何变更与关闭窗口时均自动保存。

## 文件结构

```text
MemToolShell/
├── main_win32.c        # Win32 GUI、布局、后台回溯线程、分页与实时刷新
├── mem_types.h         # 公共数据结构与配置定义
├── mem_backend.h       # 后端抽象接口
├── mem_backend_real.c  # 内存读取/写入、指针回溯与缓存交集实现
├── config_store.h      # 指针链与配置持久化接口
├── config_store.c      # 指针链格式化/解析、零依赖 JSON 读写
├── build.bat           # MinGW-W64 一键编译脚本
├── LICENSE             # MIT 开源许可证
└── 使用教程.html        # 图文使用教程（单文件，浏览器直接打开）
```

## 编译与运行

依赖：MinGW-W64（`x86_64-w64-mingw32-gcc`）。在项目目录运行：

```bat
build.bat
```

编译成功后会生成静态链接的 `MemToolShell.exe`（若提示 `ld.exe: Permission denied`，请先关闭正在运行的旧窗口）。

## 常见使用提示

- **指针链怎么看**：`module.exe+0xBASE|0xO1,0xO2,0xO3` 表示从模块基址加 `0xBASE` 出发逐级解引用（32 位读 4 字节，64 位读 8 字节），**最后一级偏移只相加、不解引用**才是最终写入地址。
- **多轮重启交集**：建议优先选择游戏本体模块或核心运行时（如 `.NET` 游戏中的 `clr.dll`），避免显卡驱动 DLL（如 `igc32.dll` / `nvd3dum.dll`）。
- **免责声明**：本工具仅用于学习 Win32 GUI 开发、内存结构分析与本地单机调试，请勿用于违反游戏服务条款或影响他人体验的场景。

## 开源声明

- **许可证**：本项目基于 [MIT License](LICENSE) 开源，版权所有 (c) 2026-2027 DreamerMist。你可以在遵守 MIT 许可（保留版权声明与许可声明）的前提下自由使用、修改、分发本项目。
- **第三方依赖**：无。全部源码仅调用 Windows 系统自带的 Win32 API（`user32` / `gdi32` / `comctl32` / `comdlg32` / `advapi32` / `shell32` / `ole32` 等）与 MinGW-W64 提供的标准 C 运行库（`-static -static-libgcc` 静态链接，受 GCC Runtime Library Exception 约束），不包含任何第三方开源库。
- **界面与素材**：未使用任何第三方图标、字体或图片素材，界面全部由系统原生控件绘制。
- **贡献与反馈**：欢迎在 [GitHub 仓库](https://github.com/DreamerMist-gif/MemToolShell) 提交 Issue 或 Pull Request；参与贡献即表示你同意以 MIT 许可证发布你的改动。

---

<a id="english"></a>

# MemToolShell (English)

A lightweight, zero-dependency Windows pointer-chain scanner and entry manager written in pure C11 and the Win32 API, statically compiled with MinGW-W64.

> 📖 **Illustrated tutorial (Chinese)**: open [`使用教程.html`](使用教程.html) in any browser — a single self-contained HTML file with embedded screenshots, no Markdown reader required.

## Features

- **Process Filtering & Auto Elevation**: Automatically checks and requests Administrator privileges on launch (guarded by `--no-elevate`). Includes live search, a *Windowed apps only* toggle, and automatic 32/64-bit detection.
- **Live Value Scanner**: Supports `int32`, `float`, and `double` first/next scans with reset. Values in the scan list **refresh live every 500 ms in place** (no flicker or scroll jump). Includes a direct **`写入选中` (Write Selected)** control to test dynamic addresses immediately before pointer scanning.
- **Threaded Pointer Scan & Disk-Spilled Chunking**:
  - Runs BFS backtracking on a background `CreateThread` worker with throttled progress updates and instant cancel support;
  - Defaults to **4-byte aligned offsets only** and applies a separate quota to system/runtime DLLs so they do not starve deeper levels;
  - Flushes every 50,000 chains to binary chunks in `ptr_cache\chunk_XXXX.ptrc` with **Prev / Next pagination** and lazy listbox rendering (hides > 500 rows with an explicit *Show All* button);
  - Merges multi-chunk results into a single binary `.ptr` file on save and streams intersections (backward compatible with legacy text `.ptr` files) using an open-addressing pointer read cache.
  - **Reserved-space limit (MB, default 1024 ≈ 1 GB)**: instead of a hard-coded chain count, the total is derived from *reserved space ÷ per-chain on-disk record size*, capping cache chunks, intersection results and saved files alike so raising the limit cannot silently fill the disk. Click **确认** to apply; the value is persisted to `space_limit.txt` beside the exe. Values larger than the free disk space are rejected, and a confirmation dialog reminds you not to exceed one third of the remaining disk space.
- **Zero-Dep JSON Config & Auto-Save**:
  - Persists entries to `<exe_dir>\entries.json` (always resolved via `GetModuleFileNameW`, immune to elevated `System32` CWD; backward compatible with `entries.txt`);
  - Supports add, rename, delete, single write, and timed freeze, with automatic saving on every modification and on window close.

## Project Layout

```text
MemToolShell/
├── main_win32.c        # Win32 GUI, layout, worker thread, pagination & live timer
├── mem_types.h         # Shared types and scan config
├── mem_backend.h       # Backend interface
├── mem_backend_real.c  # Process I/O, pointer scan & cached intersection
├── config_store.h      # Persistence interface
├── config_store.c      # Chain formatting/parsing & zero-dependency JSON I/O
├── build.bat           # MinGW-W64 build script
├── LICENSE             # MIT license
└── 使用教程.html        # Illustrated user tutorial (single-file HTML)
```

## Build

Requires MinGW-W64 (`x86_64-w64-mingw32-gcc`). Run from the project directory:

```bat
build.bat
```

This produces a statically linked `MemToolShell.exe`. Close any running instance first if `ld.exe` reports `Permission denied`.

## License

This project is licensed under the [MIT License](LICENSE) — Copyright (c) 2026-2027 DreamerMist.

It has **no third-party dependencies**: only Windows system APIs and the MinGW-W64 C runtime (statically linked with `-static -static-libgcc`, covered by the GCC Runtime Library Exception) are used. All UI elements are drawn with native Win32 controls; no third-party icons, fonts, or assets are included.

## Disclaimer

Intended for learning Win32 desktop development, memory layout analysis, and local offline debugging only. Do not use it in violation of any software's terms of service or in ways that harm others' experience. Use at your own risk.
