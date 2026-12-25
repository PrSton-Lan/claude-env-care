# Claude Env Care

[![Tests](https://github.com/PrSton-Lan/claude-env-care/actions/workflows/tests.yml/badge.svg)](https://github.com/PrSton-Lan/claude-env-care/actions/workflows/tests.yml)
[![License](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

为 macOS 和 Windows 上的 Claude Desktop、第三方网关工作区 Claude-3p 和 Claude Code 提供 **34 项本地检查**。可以把它安装为 Agent Skill，也可以直接用 Python 运行。默认只读，检查过程无需联网。

适合在切换服务商、升级客户端、清理缓存或交接电脑前，先回答三个问题。

- 旧会话还能找到对应的记录文件和工作目录吗？
- 哪些配置可能相互冲突？第三方网关选中了哪类配置？
- 维护后，原有会话、附件、记忆和指定的项目文件发生了哪些变化？

## 快速开始

需要 Python 3.9 或更新版本，使用当前桌面用户运行。只依赖 Python 标准库。已有同名技能时请先保留自己的修改，避免覆盖。

### WorkBuddy

下载 [v3.0.1 技能包](https://github.com/PrSton-Lan/claude-env-care/releases/download/v3.0.1/claude-env-care-workbuddy-v3.0.1.zip)，在 WorkBuddy 的「技能 → 添加技能 → 上传技能」中导入。重新加载技能后，在新会话中发送下面这句话。

> 使用 claude-env-care，先运行 care.py --version 确认版本为 3.0.1，再只读检查已有批次和缓存。若 Code Cache 仍在原位，列出工作区、预览的最长隔离路径和跳过原因，暂不移动文件。

Windows 新批次用四位编号替代 64 位目录名，每条缓存隔离路径缩短 60 个 UTF-16 单元。预览时检查隔离和恢复两条路径，达到 248 个单元就保留该项。旧批次仍可用新版复核和恢复。若上次操作中断，先运行 `batches` 和 `verify --batch 批次号 --work`，只对尚未处理的缓存重新预览。手动移到批次外的文件需另行核对。

### macOS

```bash
git clone https://github.com/PrSton-Lan/claude-env-care.git "$HOME/.codex/skills/claude-env-care"
cd "$HOME/.codex/skills/claude-env-care"
python3 -I -B scripts/care.py checklist --text
```

### Windows PowerShell

```powershell
git clone https://github.com/PrSton-Lan/claude-env-care.git "$HOME\.codex\skills\claude-env-care"
Set-Location -LiteralPath "$HOME\.codex\skills\claude-env-care"
py -3 -I -B scripts\care.py checklist --text
```

也可[下载 ZIP](https://github.com/PrSton-Lan/claude-env-care/archive/refs/heads/main.zip)，解压后在含有 `SKILL.md` 的目录里运行最后一条命令。使用自定义技能目录时，将仓库克隆到相应位置。其他支持 Agent Skills 的应用可按其约定加载 [SKILL.md](SKILL.md)。

在 Codex 新会话中试试这条指令

> 使用 $claude-env-care 只读检查本机 Claude 环境，按编号列出阻断项、待核实项和未覆盖范围，保留会话、项目文件与现有 API。

## 读懂检查结果

每一行包含编号、状态、证据和下一步。完整判据见[逐项验收表](references/checklist.md)。

| 编号 | 核对内容 |
|---|---|
| S01–S02 | 临时目录自检、Claude 进程状态 |
| A01–A20 | 配置来源、代理和网关线索、会话索引与工作目录、归档、授权引用、缓存候选 |
| P01–P05 | 内置工作数据、指定项目、操作范围与预览一致性 |
| V01–V05 | 每个目标的实际状态、前后摘要和批次记录 |
| M01–M02 | 需要另行确认的界面表现、实际模型和请求路径 |

`PASS` 表示该项已核验，`REVIEW` 需要核对，`BLOCK` 阻止写入，`NA` 表示不适用或没有实测。只读检查时，如果 Claude 正在运行，S02 会阻止写入，仍会输出其他检查结果。退出码 2 表示存在阻断项或执行出错。

去掉 `--text` 即可获得 JSON。自动化调用应检查 `decision`、`phase`、`written` 和各项结果。不要只看退出码。

## 示例操作

以下命令均为只读检查或预览。Windows 将 `python3` 换为 `py -3`。

```bash
# 检查工作区、配置和可隔离缓存
python3 -I -B scripts/care.py audit

# 比较不同档案的会话进度、归档和目录
python3 -I -B scripts/care.py handover

# 单独检查指定项目，将参数替换为实际的绝对路径
python3 -I -B scripts/care.py snapshot --project "/absolute/path/to/project"

# 仅预览 macOS 第三方工作区的 GPU 缓存
python3 -I -B scripts/care.py clean --scope gateway --profile mac-gateway --only GPUCache --text

# 查询已有维护批次
python3 -I -B scripts/care.py batches
```

保存工作并退出 Claude 后再执行变更。需要保护外部项目时，预览、执行、复查、恢复四个阶段都带上相同的 `--project` 参数。只有在用户明确授权且范围无误时，才给原命令追加预览返回的 `--approve` 参数。预览码用来检查内容是否变化，授权由操作者核实。

变更完成后保留批次号。用 `checklist --batch 批次号 --text` 复查，或用 `restore --batch 批次号 --text` 预览恢复。遇到缓存重建或配置被再次编辑时，工具会保留新旧文件。更多细节见[网关与交接说明](references/handover.md)和[设计依据](references/research.md)。

## 隐私与限制

- 会话比对主要读取索引和文件元数据。摘要校验会分块读取文件内容，在本地计算散列。外部项目需要显式指定。跳过的链接、凭据文件和其他排除项不会被算作已核验。
- 缓存隔离采用同卷移动，原件保留在用户目录下的 `ClaudeBackups/env-care`。隔离仍占用磁盘空间。不要上传批次目录、原始会话、设置文件或含密钥的日志。
- 技能不清除登录、不修改设备标识、钥匙串、VPN、系统代理、DNS 或防火墙，不自动合并账号。离线检查无法验证实际网络出口，也无法保证账号状态。
- 这是独立社区项目，与 Anthropic 无隶属关系。

## 测试与许可

```bash
python3 -I -B scripts/selftest.py
```

测试使用临时样本，覆盖单项隔离、会话保护、冲突拒绝、恢复和脱敏。CI 在 macOS 与 Windows 上运行测试，实际桌面登录和模型请求仍需单独验证。

本项目公开源码，采用 [MIT + NO CLAUDE License / MITNC-1.0](LICENSE)（`LicenseRef-MITNC-1.0`）。协议对 Anthropic 及条款定义的排除方保留权利，使用和再分发请阅读完整条款。该协议含主体限制，属于源码可用许可，不符合 [OSI 开源定义第 5 条](https://opensource.org/osd)。[协议来源](https://github.com/the-shop/mitnc/blob/v1.1/versions/MITNC-1.0/LICENSE)。
