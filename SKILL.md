---
name: claude-env-care
metadata:
  version: "3.0.1"
description: "按固定清单逐项检查 macOS、Windows 上的 Claude Desktop、Claude-3p 与 Claude Code。在清理缓存、优化配置、交接或恢复时自动核验会话、附件、项目、网关和设置，记录逐项结果并阻止漏检写入。"
---

# Claude 环境维护

## 第一步，直接运行清单

默认只读。用当前桌面用户和原生 Python 3.9+，无需第三方包。以当前加载的 `SKILL.md` 所在目录为工作目录，确认其中有 `scripts/care.py`。WorkBuddy 使用它提供的技能目录，不假定安装在 Codex 下。更新后先用 `care.py --version` 核对版本为 3.0.1。用户指定外部项目时，每条清单和维护命令都追加 `--project "项目绝对路径"`，一次核对一个项目。

macOS

```sh
python3 -I -B scripts/care.py checklist --text
```

Windows PowerShell

```powershell
py -3 -I -B scripts\care.py checklist --text
```

Windows 没有 py 时，用已确认的 Python 3.9+ 替换 `py -3`。其他代理可从解压后的同一目录直接执行以上脚本，不依赖 Codex 插件或 Claude 登录。下文命令省略了解释器到 `care.py` 的部分。

## 第二步，按脚本结果分支

1. 完整保留 S01–S02、A01–A20、P01–P05、V01–V05、M01–M02 共 34 项。每项都有结论、证据和下一步。漏项、重复、缺证据或脚本报错时停止。按[逐项验收表](references/checklist.md)查具体标准。去掉 `--text` 可取 JSON。
2. 看 `decision`。**STOP** 表示停止写入，先报告具体编号。**REPORT** 表示只需报告本次检查或核验结果。**CHECK_AUTHORIZATION** 表示已预览，需核对用户授权。退出码 2 时即使已生成报告也不要继续写入。退出码 0 仍要检查 REVIEW 和 NA。
3. 仅检查、开发、安装和交接评估请求到此结束。交接时核对 `handover`，遇到会话差异保留双方。清理或优化意图不明确时，给出候选项和影响。禁止猜测账号、目录、保留天数或要删的配置。不要把多个网关、已有账号字段或旧文件当成需要删除的证据。
4. 只有用户要求变更时才进入第三步。S02 阻断时请用户保存工作并正常退出 Claude。在 Claude 内运行的代理应让用户在独立终端或其他代理执行写入，不能强制结束进程。开发时不得通过修改检测逻辑来操作真实用户目录。

## 第三步，仅预览获准范围

下列命令加 `--text` 可读中文。用 `audit` 的 `cache_files` 取得真实工作区和子项。比如 `mac-gateway/GPUCache` 对应 `--scope gateway --profile mac-gateway --only GPUCache`。只允许单个子项时，禁止省略后两个参数。清理、配置和恢复会自动重跑清单。

| 命令 | 作用 |
|---|---|
| `clean --scope desktop` | 普通桌面端缓存 |
| `clean --scope gateway --profile mac-gateway --only GPUCache` | 示例，仅隔离指定安装的 GPU 缓存。工作区标签和子项取自 audit.cache_files |
| `clean --scope cli` | 默认 CLI 下的模型目录缓存与更新说明 |
| `optimize --area compaction` | 撤销用户关闭压缩或自定义压缩阈值的覆盖 |
| `optimize --area window` | 撤销用户自设的上下文窗口与未知模型窗口覆盖 |
| `optimize --area output` | 撤销用户自设的输出和思考预算 |
| `optimize --area timeout` | 撤销 API 请求超时覆盖 |
| `optimize --keep-provider vertex` | 示例，仅处理多个已开启的云服务商开关。由用户指定保留 bedrock、vertex 或 foundry。检测到用户级自定义网关或宿主管理时停止 |
| `retain --days 90` | 示例，仅延长用户级 CLI 历史保留天数，先检查组织与项目政策 |
| `batches`、`checklist --batch 批次号 --text` | 查找批次并核验隔离区、配置和工作摘要 |
| `restore --batch 批次号` | 预览恢复本批原件或配置 |

`--scope`、`--area` 和 `--only` 各自可以重复。省略 `--profile` 会覆盖该范围下所有已识别的安装位置。指定单个子项必须同时给出工作区。按症状选最小范围，保留正常的自定义配置。优化只撤销选定的用户级环境覆盖，让客户端重新按实际来源取值。不要把恢复默认值当成对所有模型有效的性能优化。

### Windows 长路径和旧批次

1. 上次操作中断时，先用 `batches` 和 `verify --batch 批次号 --work` 核对已移动的项目。已隔离的项目不要重做。若曾手动移到批次外，保留原件并单独报告，不纳入自动恢复。
2. 如果只剩 `Code Cache`，用 `audit` 确认工作区，带原范围、实际 `--profile` 和 `--only "Code Cache"` 重新预览。不要沿用旧预览码。多个工作区都匹配且无法确定目标时先确认。
3. 检查 P04 和 `windows_paths` 中的源、目标长度。新批次使用四位短目录。任一路径达到 248 个 UTF-16 单元时保留该项，查看 `skipped_reasons`。不得另写脚本把缓存移到批次外，也不要修改系统长路径策略。

## 第四步，执行并交付

1. 阶段 `preview` 表示尚未写入。逐项对比 targets、skipped、fields 或保留天数。预览码用于核对内容。已有针对同一范围的明确授权时，原命令照抄，仅在末尾追加脚本给出的 `--approve` 和 16 位预览码。无授权、无预览码、目标含无关项或缺少指定项时停止。禁止自行生成预览码或绕过入口直接调用内部函数。
2. 只有 `phase=applied` 才能汇报本次写入。脚本自动复核并保存验收记录。出现阻断、超时、异常退出或断点续做时，先运行 `batches`，再执行 `checklist --batch 批次号 --text`，原有项目参数照带。必要时用 `verify --batch 批次号 --work` 定位逐项状态。已发生写入时切勿盲目重跑。
3. 指定恢复时按批次逆序操作，先用 `restore --batch 批次号 --text` 预览。若文件已重建、损坏或已有新改动，保留双方，禁止删除新文件来强制恢复。后续正常工作也会改变摘要。
4. 交付时报告本次阶段、实际变更和批次号，附 34 项总数及各状态数量。列出所有阻断项和待核实项的编号、证据、处理建议。单列未核验范围，用户要求逐条确认时给出完整清单。M01 和 M02 只能凭另外取得的实际证据补充，不能靠修改脚本结果补齐。未经授权不发测试消息。

隔离区为当前用户的 `ClaudeBackups/env-care/批次号`。采用同卷移动，仍占磁盘空间。批次可能包含私有缓存，保持本地私有，不上传、不自动销毁。`pending` 以实际文件核验为准。配置清单仅保留可逆的非秘密改动片段或天数及摘要，不复制整份设置。

不碰钥匙串、系统凭据、浏览器数据、设备标识、注册表、VPN、PAC、DNS、hosts、防火墙、MCP、Hooks、Skills 或计划任务。账号交接用官方退出流程。账号警告按[官方申诉说明](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals)处理。有关目录、白名单、来源与限制见[调研与适配依据](references/research.md)和[交接与网关处理](references/handover.md)。
