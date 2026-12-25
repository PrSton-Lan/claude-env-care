# 交接与网关处理

## 与两个项目逐项对照

[旧链接](https://github.com/shouxindehai/claude-trace-cleaner-skill)已跳转到 [Claude Torch](https://github.com/shouxindehai/claude-torch)。本技能独立实现下列检查和回滚，不要求安装或运行外部清理器。

| 参考实现 | 已纳入的能力 | 处理边界 |
|---|---|---|
| [Torch 的账号盘点与预演](https://github.com/shouxindehai/claude-torch/blob/main/scripts/claude_torch.py) | 分工作区统计匿名账号和组织，标记本地登录字段、凭据文件、Cookie 存储和旧备份的存在性 | 目录或文件存在时不得推断仍然登录。只读检查不打开 Cookie 库、钥匙串或凭据文件 |
| [Torch 的会话接续和侧栏](https://github.com/shouxindehai/claude-torch/blob/main/scripts/claude_torch.py) | 核对同一会话的完成轮数、工作目录、归档、侧栏分组、权限和计划任务引用 | 交接时不自动绑定账号、改写索引、复制授权、定时任务或组织数据。保留各版本，另行确认接收范围 |
| [Torch 的备份与恢复](https://github.com/shouxindehai/claude-torch) | 维护前后工作数据摘要，隔离批次和无覆盖恢复 | 不生成带旧登录信息的整机备份，不自动永久删除任何备份 |
| [Gateway Reset 的扫描](https://github.com/shouxindehai/claude-desktop-gateway-reset/blob/main/scripts/scan.ps1) | 普通与第三方工作区、网关配置库、API 字段、用户和机器级环境、托管偏好和策略、hosts 线索 | 仅读取已知来源。WinHTTP、根证书、浏览器代理和防火墙未覆盖。没有发送网络请求 |
| [Gateway Reset 的重置](https://github.com/shouxindehai/claude-desktop-gateway-reset/blob/main/scripts/reset.ps1) | 定向预览、按明确范围恢复用户设置、验证差异和回滚 | 保留整个 Claude-3p 工作区、有效 API、凭据助手及企业策略。不能把清空 ANTHROPIC_*、移动工作区或批量编辑 hosts 当成普通维护 |

## 交接流程

1. 运行 `audit` 和 `handover`。检查 `comparison.status`、各工作区与匿名组织的 `missing_from_union`、`unreadable`、`cwd` 和 `archive`。只有可读索引参与比较。`shared_sessions` 包括同一工作区下的不同档案，跨工作区数量看 `shared_between_roots`。匿名序号只在当次结果中有效。缺项可能是某个档案的独有会话。完成轮数有差异时保留各版本。
2. 记录 `snapshot` 的文件数、摘要与排除数。论文目录等外部资料按明确指定的目录分别运行 `snapshot --project "绝对路径"`。遇到外置盘未挂载、符号链接、工作目录缺失或摘要不完整时，先说明未核验范围。不要让工具遍历整个用户目录。内容摘要不含文件权限和扩展属性。
3. 交接给其他人之前确认其有权接收对话、记忆与文件。保留的历史可能包含个人信息、过往输入的密码、客户数据和附件。若要将电脑交给不同人员，优先使用独立系统用户，仅分享经批准的材料。继续使用本人第三方 API 时跳过退出步骤，保留服务商配置。
4. 只有已明确授权退出指定账号时才使用产品内的退出功能。独立 CLI 可按[官方命令说明](https://code.claude.com/docs/en/cli-reference)用 `claude auth status` 判别来源，仅报告认证类别。明确要退出该 CLI 的官方登录时可执行 `claude auth logout` 再检查状态。不要把检查命令的原始输出贴进对话。桌面与浏览器分别使用自身的退出入口。全设备退出会影响其他设备，须另有明确指令，见[官方说明](https://support.claude.com/en/articles/10310342-how-do-i-log-out-of-all-active-sessions)。
5. 接收方正常初始化并重开原工作区后，再次执行 `handover` 和 `audit`，核对历史列表、输入框、项目路径和最后一轮进度。不要发送测试消息。若会话没显示，应先保留现有材料，核实项目、档案和本地备份。账号不同可能导致可见记录不同，工具不进行跨账号自动导入。
6. 再核验外部项目摘要。登录、正常退出或新建会话可能改变客户端索引。对比每组的计数与摘要，在用户同意前不回滚后续工作。

## 配置排障和可逆优化

查看 [Desktop 配置参考](https://claude.com/docs/third-party/claude-desktop/configuration)、[数据存储说明](https://claude.com/docs/third-party/claude-desktop/data-storage)和 [Claude Code 环境变量](https://code.claude.com/docs/en/env-vars)。

- `gateway.profiles` 区分桌面设置与配置库，`saved` 是候选数量，`selected` 是元数据指向的配置。网关为本机地址时可能是用户选用的本地服务。先核对宿主实际选择。出现 `unknown` 或 `partial` 时保留所有现有设置。
- `gateway.policy` 在 Mac 上检查可读的托管偏好文件，在 Windows 上检查 64 位视图中的 Claude、ClaudeCode 与兼容性策略及机器环境。托管策略应由管理员核实。hosts 仅统计与 Claude 或 Anthropic 相关的有效别名，不能推断请求实际走向。
- 若用户明确要从第三方部署返回官方登录，先保留配置库与会话，在客户端可用的部署模式选择器中切换。若被托管策略锁定，停止并说明限制。不得以重置整个数据目录替代部署模式切换。
- `compaction` 作用于 DISABLE_COMPACT、DISABLE_AUTO_COMPACT 和 CLAUDE_AUTOCOMPACT_PCT_OVERRIDE。`window` 作用于 CLAUDE_CODE_MAX_CONTEXT_TOKENS 和 CLAUDE_CODE_DISABLE_UNKNOWN_MODEL_WINDOW_ENFORCEMENT。使用网关别名时先核对模型可用窗口，保留有意设置的值。客户端显示的预算不保证服务端支持。
- `output` 作用于 CLAUDE_CODE_MAX_OUTPUT_TOKENS 和 MAX_THINKING_TOKENS。`timeout` 只处理 API_TIMEOUT_MS。网关响应慢时恢复默认超时可能缩短等待时间。没有诊断依据时不执行。
- `--keep-provider` 只在默认用户设置中已有多个启用的云开关时使用。用户需明确保留哪一个。先检查项目、登录环境、宿主和托管配置，确认切换不会改变预期服务。不要修改 URL、令牌、代理或认证助手。
- `retain` 只延长用户级 cleanupPeriodDays。缺省按 30 天计算，工具上限 36500 天。桌面与 Cowork 的 desktopSessionCleanupPeriodDays 单独检查。保留时间延长会增加历史数据存量，需符合用户或组织要求。
- 所有配置变更一次只写默认用户 settings.json。清单保留需恢复的布尔或数字覆盖片段与摘要。重复键、文件超过 4 MiB、非常规值、重定向或后续修改均不强制写入。重新启动对应客户端后，核对生效来源，按需用现有会话的 /status，不发消息。

## 本地维护范围

普通与第三方桌面端的缓存候选为 Cache、Cache.noindex、Code Cache、GPUCache、GPUPersistentCache、DawnGraphiteCache、DawnWebGPUCache、GraphiteDawnCache、ShaderCache、GrShaderCache、DawnCache。仅处理带桌面标记的工作区。前两项存在链接时成对跳过。CLI 仅检查 cache/changelog.md 和 cache/model-catalog。检测到会话、常见论文及项目文件、特殊文件或硬链接时跳过相应缓存项。名单无法识别任意自定义文件，因此只做可恢复隔离。项目和工作摘要的每次扫描有 120 秒软超时，读取异常会停止操作。

原生 Windows 在常见安装位置外，另识别 LocalAppData 下的 Claude-Data、AnthropicClaude 及 MSIX LocalCache/Local/Claude-Data。候选路径可能属于旧版本。使用 `--profile` 限定单处，再用 `--only` 限定子项。禁止把 LocalCache 或 Claude-3p 整体当作缓存。

隔离区含原始缓存，不能当作已擦除个人数据的证明。只读手段无法确认钥匙串、浏览器、其他进程及服务端会话的实际状态。Hash 用于发现意外变化，对能同时修改清单和数据的本地操作者不提供抗篡改保证。
