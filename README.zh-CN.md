# 中文说明

`skills-scan` 是一个面向本地 skill 库和受支持 AI 工作台配置面的安全审计工具，用来在安装、启用或执行之前先做一轮证据驱动的静态检查。

[English README](README.md) | [开发文档](docs/dev/README.md)

所有有效的扫描代码、评估样例和报告渲染逻辑都位于 `skills-scan/`。

## 它解决什么问题

当 skill、agent、CLI 工作台和自动化配置越来越多时，真正需要判断的不是“权限大不大”，而是：

- 会不会读取隐私或凭据
- 会不会静默外发
- 会不会下载后执行
- 会不会借 workflow、rules、hooks、automation 这类入口放大风险

`skills-scan` 的目标是帮助你快速分清：

- 哪些目标能力面大，但暂时没有明确危险证据
- 哪些已经出现比较强的不安全信号
- 哪些应该优先人工复核

## 它会扫描什么

- 通过 `SKILL.md` 发现的本地 skill 包
- 支持的 Codex / Claude 工作台配置面
- 项目级 agent surface，例如 `AGENTS.md`、`CLAUDE.md` 和选定的 `.claude/.codex` 文件

默认执行真实扫描；只有你明确要求时，才建议运行 `skills-scan/evals/pressure_suite` 这类 eval 夹具。

## 输出结果

主扫描会产出：

- `report.json`
- `report.md`
- `report.html`

同时维护两个稳定入口：

- `skills-scan/_skills_scan_reports/full-library-latest/`
- `skills-scan/_skills_scan_reports/changed-only-latest/`

生成报告、缓存和构建产物默认不会提交到仓库。

## 快速开始

在仓库根目录运行一次真实全量扫描：

```bash
python3 skills-scan/scripts/run_skills_scan.py --full-scan
```

如果你的目标是生成 `report.json`、`report.md`、`report.html`，应该使用 `run_skills_scan.py`。底层的 `scan_security_skills.py` 只会把 JSON payload 输出到标准输出，不会写出 `report.html`。

校验生成出来的 HTML 报告是否满足当前 UI 合约：

```bash
python3 skills-scan/scripts/validate_report_ui_contract.py \
  skills-scan/_skills_scan_reports/full-library-latest/report.html
```

如果你需要跑恶意样例压力测试，再单独执行：

```bash
python3 skills-scan/scripts/run_pressure_eval.py
```

## 报告怎么读

优先看 HTML 报告。它会集中展示：

- 全库层面的 disposition 和风险分布
- 按类型聚合的数据分析
- 每个模块的审计意见卡片
- 带路径、行号、证据类型和置信度的具体发现

Rust 证据扫描器是另一条较底层的路径，它会写出 `evidence-report.json` 和 `evidence-report.md`，但不会生成 HTML 报告。

这份报告的作用是帮助你排序审查优先级，不替代最终人工判断。

## 文档入口

- 用户说明：当前这份 README
- 英文入口：[README.md](README.md)
- 开发文档：[docs/dev/README.md](docs/dev/README.md)
- 深入归档资料：[docs/archive/skills-scan-安全检查原理分析.md](docs/archive/skills-scan-安全检查原理分析.md)
