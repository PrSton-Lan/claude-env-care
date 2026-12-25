# Claude 环境维护的调研与适配依据

如果目标是处理桌面白屏、升级后缓存异常、第三方 API 设置冲突，先定位工作区，再做最小范围的隔离。公开资料没有给出清缓存能降低封号率的可复现数据。账号警告与停用请走 [Anthropic 官方处理与申诉渠道](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals)。本工具不改账号、设备标识或网络路径。

## 先判断该做什么

| 观察结果 | 建议动作 |
|---|---|
| 仅第三方桌面端白屏，普通版正常 | 先看第三方目录是否识别正确。保存工作后正常退出，预览 `clean --scope gateway`。只隔离本次确认的范围。 |
| 切换 API 后模型或认证不符 | 对照 `audit` 中的源、字段、端点类别。用宿主的设置页面或现有 CLI 会话的 `/status` 核对实际来源。先核实多处定义和托管优先级。 |
| 配置里存在回环地址 | 分别核对系统 PAC、代理和用户配置。已保存的地址无法证明实际请求路径。保持 VPN 和代理状态原样。 |
| 工作目录消失、桌面会话空白或附件丢失 | 暂停清理。核对原工作目录、挂载盘、会话索引与正文的匹配结果，优先查已有备份。 |
| 想避免命令行历史被自动过期 | 先检查用户、项目、托管设置，确认允许更长保留后使用 `retain`。额外制定独立的数据备份方案。 |
| 只想腾出磁盘空间 | 隔离缓存仍占用空间。核对批次及新缓存后，再另行决定原件保留时间。工具没有永久删除命令。 |

## 文件位置与保护理由

| 环境 | 探测位置与处理 |
|---|---|
| macOS 桌面端 | `~/Library/Application Support/Claude`、`~/Library/Application Support/Claude-3p`。两者分别预览，日志目录不参与。 |
| Windows 常见位置 | 分别检查 `%LOCALAPPDATA%` 和 `%APPDATA%` 下的 `Claude`、`Claude-3p`。旧版与新版可能并存。 |
| Windows MSIX | 检查 `%LOCALAPPDATA%\Packages\Claude_pzs8sxrjxfjjc\LocalCache` 下的 `Local` 和 `Roaming`，各自再检查两个工作区。绝不整目录处理 LocalCache。 |
| Windows 其他版本 | 另检查 `%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc`。此路径来自社区实测，需有桌面工作区标记才纳入预览。 |
| Claude Code | 默认用户目录下的 `.claude`。检查当前进程指定的 `CLAUDE_CONFIG_DIR`。非默认位置只读。项目级 `.claude/settings.json` 和 `.claude/settings.local.json` 只在指定项目时检查。 |

- [第三方桌面端数据存储说明](https://claude.com/docs/third-party/claude-desktop/data-storage)区分工作区、日志、配置库、会话与产出。`claude-code-sessions` 下的索引可能保存标题和工作目录，正文往往位于 `~/.claude/projects`。检查器读取索引中的关联 ID 和归档标记，对外仅报告计数。保留 `typed-artifacts`、`local-agent-mode-sessions`、`scratch-workspaces`、`configLibrary`、`vm_bundles` 和用户产出目录。
- [Claude Code 目录说明](https://code.claude.com/docs/en/claude-directory)列出粘贴正文、附件、文件历史、插件数据与保留期。保留 `paste-cache`、`image-cache`、临时附件、草稿、项目记录和快照。默认 CLI 历史清理周期为 30 天，实际受版本和策略影响。桌面与 Cowork 的 `desktopSessionCleanupPeriodDays` 另行检查，详见[设置字段参考](https://code.claude.com/docs/en/settings-reference)。
- [官方 Windows 部署说明](https://support.claude.com/en/articles/12622703-deploy-claude-desktop-for-windows)和 [Microsoft 的 MSIX 路径说明](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-behind-the-scenes)解释安装方式与路径重定向。社区反馈记录了[旧 MSIX 位置](https://github.com/anthropics/claude-code/issues/58421)、[更新后出现的新数据根](https://github.com/anthropics/claude-code/issues/103860)及[会话索引与正文错位](https://github.com/anthropics/claude-code/issues/85798)。多个目录存在时不自动选最新目录、合并或重置应用。
- [设置作用域与优先级](https://code.claude.com/docs/en/settings)、[环境变量](https://code.claude.com/docs/en/env-vars)和[网关接入](https://code.claude.com/docs/en/llm-gateway-connect)用于设计只读检查。脚本只列出字段、是否重复、端点类型和有效的保留天数。覆盖当前脚本环境、macOS 登录环境或 Windows 用户环境、可见的托管 JSON 与片段，不读取登录凭据库、第三方数据库、远程策略或其他进程的环境块。宿主注入、启动参数和运行时路由需要在实际客户端复核。
- [桌面端使用说明](https://code.claude.com/docs/en/desktop)与[数据使用说明](https://code.claude.com/docs/en/data-usage)可用于区分本地和远端会话。本机维护只覆盖当前用户的原生目录。WSL、SSH、虚拟机、云端记录和其他用户不在处理范围内。

## 12 个公开项目对照

下表区分仓库说明与源码参考。只借鉴设计，未调用这些工具，也没有把它们打进安装包。项目对功能的描述不作为账号安全效果的测量结果。

| 参考项目 | 参考点 | 落在本技能中的做法 |
|---|---|---|
| [Pluviobyte/claude-ban-clean](https://github.com/Pluviobyte/claude-ban-clean) | 分项检查与备份核验 | 先预览再操作，认证和账号字段全部保留 |
| [quinnjr/claude-cleaner](https://github.com/quinnjr/claude-cleaner) | 目录分类、活动文件和预演 | 按工作区区分目标，进程活跃时拒绝写入 |
| [ggfevans/claude-prune](https://github.com/ggfevans/claude-prune) | 清理前列出影响 | 缓存按白名单选择，不按年龄清理会话 |
| [GarrickZ2/claude-code-cleaner](https://github.com/GarrickZ2/claude-code-cleaner) | 分类统计与磁盘评估 | 分项计数、总体积，排除整个项目目录 |
| [perereus/claude-code-transfer](https://github.com/perereus/claude-code-transfer) | 离线快照和恢复 | 恢复时核对目标，已有同名内容就保留双方 |
| [DazzleML/Claude-Session-Backup](https://github.com/DazzleML/Claude-Session-Backup) | 历史快照与缺失检测 | 对照索引和记录文件，避免把正文写入新的版本库 |
| [mthamil107/claude-session-manager](https://github.com/mthamil107/claude-session-manager) | Windows 会话级管理 | Windows 单独探测，按会话标识统计 |
| [AmirAM03/CLISessionManager](https://github.com/AmirAM03/CLISessionManager) | 多客户端记录查找和恢复 | 分开检查桌面索引与命令行会话，无需启动本地 Web 服务 |
| [CC Switch 的服务商管理代码](https://github.com/farion1231/cc-switch/blob/main/src-tauri/src/services/provider/mod.rs) | 服务商配置可能由不同宿主管理 | 报告不同设置来源，保持已有第三方服务、MCP 和 Skills |
| [ccusage/ccusage](https://github.com/ccusage/ccusage) | 本地记录聚合统计 | 只统计存在且非空的记录 ID，无需解析用量或正文 |
| [BleachBit 的动作实现](https://github.com/bleachbit/bleachbit/blob/master/bleachbit/Action.py) | 路径和动作边界 | 仅接受解析成功的固定候选目标，拒绝路径跳转 |
| [restic 的恢复实现](https://github.com/restic/restic/blob/master/cmd/restic/cmd_restore.go) | 恢复核验 | 移动前后比对相对名称、文件类型与内容摘要，拒绝覆盖变更 |

## 如何验证新版本

先运行 `scripts/selftest.py`。它在临时用户目录创建测试数据，覆盖中文路径、Windows 安装布局、进程与链接保护、设置还原、隔离后重建、中断恢复、脱敏与会话对应。模拟布局只能校验目录选择与逻辑，Windows 文件锁、ACL、长路径和 PowerShell 进程查询需要在原生 Windows 上复验。若出现失败，先保持只读。

在获得写入范围后，保存应用工作，正常退出，执行预览、隔离、核验。要演练恢复，在重开应用前执行恢复并核验原始内容。检查实际功能时，再由用户正常打开原工作区并查看原会话。不要拿真实用户的唯一一份对话做实验。
