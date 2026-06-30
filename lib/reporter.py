"""
报告生成模块 —— 支持终端彩色输出和 Markdown 格式报告
"""
import json
import sys
from typing import List

from .models import AuditReport, JavaFileInfo, LibrarySummary, CVEMatch, ConfigIssue, ExploitChain, PrerequisiteItem, ApiEndpoint
from .rules import FRAMEWORK_PATTERNS


# ============================================================
# ANSI 终端颜色
# ============================================================
class Color:
    RED = '\033[91m'; GREEN = '\033[92m'; YELLOW = '\033[93m'
    BLUE = '\033[94m'; MAGENTA = '\033[95m'; CYAN = '\033[96m'
    WHITE = '\033[97m'; BOLD = '\033[1m'; DIM = '\033[2m'
    RESET = '\033[0m'
    BG_RED = '\033[41m'; BG_GREEN = '\033[42m'; BG_YELLOW = '\033[43m'


def _c(text: str, color: str) -> str:
    return f"{color}{text}{Color.RESET}"


# ============================================================
# Markdown 报告生成器 (核心交付物)
# ============================================================
class MarkdownReporter:
    """生成 Markdown 格式的中文审计报告"""

    @staticmethod
    def generate(report: AuditReport) -> str:
        """生成完整 Markdown 报告，返回字符串"""
        lines = []
        _a = lines.append

        # 标题
        _a("# Java 源码安全审计报告")
        _a("")
        _a(f"> 扫描时间：{report.scan_time}  ")
        _a(f"> 源码目录：`{report.source_dir}`  ")
        _a(f"> 扫描规模：{report.total_files} 个文件，共 {report.total_size_mb:.1f} MB  ")
        _a("")
        _a("---")
        _a("")

        # 目录导航
        MarkdownReporter._section_toc(report, _a)

        # 各章节
        MarkdownReporter._section_overview(report, _a)
        MarkdownReporter._section_api_endpoints(report, _a)          # API 接口清单
        MarkdownReporter._section_components(report, _a)
        MarkdownReporter._section_attack_surface(report, _a)
        MarkdownReporter._section_high_risk(report, _a)
        MarkdownReporter._section_cve(report, _a)
        MarkdownReporter._section_config(report, _a)
        MarkdownReporter._section_exploit_chains(report, _a)
        MarkdownReporter._section_exploit_methods(report, _a)
        MarkdownReporter._section_summary(report, _a)
        _a("")

        return '\n'.join(lines)

    # ===== 各章节 =====

    # 章节锚点: 使用显式 HTML id 确保跨渲染器兼容
    SEC_ANCHORS = {
        "一、项目结构概览": "sec-overview",
        "二、API 接口清单": "sec-api",
        "三、运行时组件映射": "sec-components",
        "四、攻击面分析": "sec-attack-surface",
        "五、高风险代码模式": "sec-high-risk",
        "六、已知 CVE 漏洞匹配": "sec-cve",
        "七、配置安全分析": "sec-config",
        "八、攻击利用链分析": "sec-exploit-chains",
        "九、攻击方式详细分析": "sec-exploit-methods",
        "十、审计总结": "sec-summary",
    }

    @staticmethod
    def _sec(title: str, _a):
        """输出带锚点的章节标题"""
        anchor = MarkdownReporter.SEC_ANCHORS.get(title, "")
        if anchor:
            _a(f'<a id="{anchor}"></a>')
        _a(f"## {title}")
        _a("")

    @staticmethod
    def _section_toc(report: AuditReport, _a):
        """目录导航"""
        n_cve = len(CVEMatcher_dedup(report.cve_matches))
        n_chain = sum(1 for c in report.exploit_chains if c.exploitable)
        n_config = len(report.config_issues)
        n_attack = len(report.attack_surface)
        n_ep = len(report.api_endpoints)

        _a("## 目录")
        _a("")

        chapters = [
            ("一、项目结构概览", True),
            ("二、API 接口清单", n_ep > 0),
            ("三、运行时组件映射", True),
            ("四、攻击面分析", n_attack > 0),
            ("五、高风险代码模式", True),
            ("六、已知 CVE 漏洞匹配", True),
            ("七、配置安全分析", n_config > 0),
            ("八、攻击利用链分析", True),
            ("九、攻击方式详细分析", n_chain > 0),
            ("十、审计总结", True),
        ]

        for title, _active in chapters:
            anchor = MarkdownReporter.SEC_ANCHORS.get(title, "")
            href = f"#{anchor}" if anchor else ""

            badge = ""
            if title == "一、项目结构概览":
                badge = f" — {len(report.project_files)} 文件 | {len(report.library_summaries)} 库"
            elif title == "二、API 接口清单" and n_ep > 0:
                badge = f" — {n_ep} 个接口"
            elif title == "四、攻击面分析" and n_attack > 0:
                badge = f" — {n_attack} 个暴露组件"
            elif title == "五、高风险代码模式":
                badge = f" — {len(report.high_risk_files)} 个高风险文件"
            elif title == "六、已知 CVE 漏洞匹配":
                badge = f" — {n_cve} 个 CVE"
            elif title == "七、配置安全分析" and n_config > 0:
                badge = f" — {n_config} 项风险"
            elif title == "八、攻击利用链分析":
                badge = f" — {n_chain} 条可利用"

            _a(f"- [{title}]({href}){badge}")

        _a("")
        _a("---")
        _a("")

    @staticmethod
    def _section_overview(report: AuditReport, _a):
        """第1章：项目结构概览"""
        MarkdownReporter._sec("一、项目结构概览", _a)
        _a("")

        # 项目代码
        n = len(report.project_files)
        _a(f"### 1.1 项目自身代码（{n} 个文件）")
        _a("")
        if report.project_files:
            _a("| 文件路径 | 类型 | 注解 | 框架组件 | 风险 |")
            _a("|---------|------|------|---------|------|")
            for f in sorted(report.project_files, key=lambda x: x.path):
                short = f.path.replace(report.source_dir, '').lstrip('/')
                anns = ', '.join(f'`@{a}`' for a in f.annotations) if f.annotations else '-'
                fws = ', '.join(f.detected_frameworks) if f.detected_frameworks else '普通类'
                risk = f"**{f.risk_level}**" if f.risk_level in ('HIGH', 'CRITICAL') else f.risk_level
                _a(f"| `{short}` | {f.class_type} | {anns} | {fws} | {risk} |")
        else:
            _a("> 未检测到项目自身代码，该项目可能完全由第三方依赖构成。")
        _a("")

        # 第三方库
        libs = report.library_summaries
        _a(f"### 1.2 第三方依赖库（{len(libs)} 个）")
        _a("")
        if libs:
            _a("| 库名称 | 文件数 | 大小 |")
            _a("|-------|-------|------|")
            for l in libs[:30]:
                size = f"{l.total_size / 1024:.0f} KB" if l.total_size < 1024 * 1024 else f"{l.total_size / 1024 / 1024:.1f} MB"
                _a(f"| {l.name} | {l.file_count} | {size} |")
            if len(libs) > 30:
                _a(f"| ... 还有 {len(libs) - 30} 个库 | | |")
        _a("")

    @staticmethod
    def _section_api_endpoints(report: AuditReport, _a):
        """第2章：API 接口清单"""
        MarkdownReporter._sec("二、API 接口清单", _a)
        _a("")

        endpoints = report.api_endpoints
        if not endpoints:
            _a("> 未提取到 API 端点。可能原因：")
            _a("> 1. 项目代码中不包含 @RequestMapping / @GetMapping 等注解")
            _a("> 2. 反编译代码丢失了注解信息")
            _a("> 3. 该项目为纯后端服务，无 HTTP 接口")
            _a("")
            return

        # 按风险分组
        source_eps = [e for e in endpoints if not e.is_inferred]
        inferred_eps = [e for e in endpoints if e.is_inferred]
        high_risk_eps = [e for e in endpoints if e.risk_level in ("HIGH", "CRITICAL")]
        medium_risk_eps = [e for e in endpoints if e.risk_level == "MEDIUM"]
        low_risk_eps = [e for e in endpoints if e.risk_level not in ("HIGH", "CRITICAL", "MEDIUM")]

        _a(f"共提取到 **{len(endpoints)}** 个 API 接口：")
        _a(f"- 🔴 高风险接口: {len(high_risk_eps)} 个")
        _a(f"- 🟡 中风险接口: {len(medium_risk_eps)} 个")
        _a(f"- ℹ️ 信息级接口: {len(low_risk_eps)} 个")
        if inferred_eps:
            _a(f"- 📋 框架推断: {len(inferred_eps)} 个 (Actuator/Gateway/Nacos/路由)")
        if source_eps:
            _a(f"- 📝 源码提取: {len(source_eps)} 个")
        _a("")

        # 推断端点部分
        if inferred_eps:
            _a("### 2.1 框架推断端点（配置文件驱动）")
            _a("")
            _a("> 以下端点由配置文件推演得出，非源码中显式定义。这些端点是 Spring Boot / Spring Cloud Gateway / Nacos 等框架在运行时自动暴露的。")
            _a("")
            _a("| HTTP 方法 | 完整 URL | 端点说明 | 风险 |")
            _a("|----------|---------|---------|------|")
            method_order = {"GET": 0, "POST": 1, "PUT": 2, "DELETE": 3, "PATCH": 4, "ANY": 5}
            for ep in sorted(inferred_eps, key=lambda e: (
                    method_order.get(e.http_method, 9),
                    e.path,
                    e.class_name)):
                risk_label = f"**{ep.risk_level}**" if ep.risk_level in ("HIGH", "CRITICAL") else ep.risk_level
                _a(f"| `{ep.http_method}` | `{ep.path}` | {ep.class_name} | {risk_label} |")
            _a("")

        # 源码端点部分
        if source_eps:
            label_id = "2.2" if inferred_eps else "2.1"
            _a(f"### {label_id} 源码提取端点")
            _a("")
            _a("| HTTP 方法 | 路径 | 所在类 | 风险 |")
            _a("|----------|------|------|------|")
            method_order = {"GET": 0, "POST": 1, "PUT": 2, "DELETE": 3, "PATCH": 4, "ANY": 5}
            for ep in sorted(source_eps, key=lambda e: (
                    method_order.get(e.http_method, 9),
                    e.path,
                    e.class_name)):
                risk_label = f"**{ep.risk_level}**" if ep.risk_level in ("HIGH", "CRITICAL") else ep.risk_level
                _a(f"| `{ep.http_method}` | `{ep.path}` | `{ep.class_name}` | {risk_label} |")
            _a("")

        # 高风险接口摘要
        if high_risk_eps:
            label_id = "2.3" if source_eps and inferred_eps else ("2.2" if source_eps else "2.1")
            _a(f"### {label_id} 高风险 API 接口")
            _a("")
            _a("| HTTP 方法 | 路径 | 端点说明 |")
            _a("|----------|------|------|")
            for ep in sorted(high_risk_eps, key=lambda e: e.path):
                desc = ep.class_name
                _a(f"| `{ep.http_method}` | `{ep.path}` | {desc} |")
            _a("")

    @staticmethod
    def _section_components(report: AuditReport, _a):
        """第3章：运行时组件映射"""
        MarkdownReporter._sec("三、运行时组件映射", _a)
        _a("")

        if not report.components:
            _a("> 项目代码中未检测到 Spring 等框架组件。")
            _a("")
            return

        for comp in report.components:
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡",
                    "LOW": "🟢", "INFO": "ℹ️"}.get(comp.risk, "⚪")
            _a(f"### {icon} {comp.description}")
            _a(f"- 风险等级：**{comp.risk}**")
            _a(f"- 涉及类：")
            for cls in comp.classes:
                _a(f"  - `{cls}`")
            _a("")

    @staticmethod
    def _section_attack_surface(report: AuditReport, _a):
        """第4章：攻击面分析"""
        MarkdownReporter._sec("四、攻击面分析", _a)
        _a("")

        # 入口点
        if report.entry_points:
            _a("### 4.1 应用入口点")
            _a("")
            for ep in report.entry_points:
                _a(f"- `{ep}`")
            _a("")

        # 暴露组件
        if report.attack_surface:
            _a(f"### 4.2 暴露的外部接口（{len(report.attack_surface)} 个）")
            _a("")
            for f in report.attack_surface:
                fws = ', '.join(f.detected_frameworks)
                _a(f"- **[{f.risk_level}]** `{f.class_name}` — {fws}")
                for reason in f.risk_reasons:
                    _a(f"  - ⚠️ {reason}")
            _a("")
        else:
            _a("> 项目代码中未发现直接暴露的 Web 端点。")
            _a("> 请检查配置文件中的路由定义和 Actuator 配置。")
            _a("")

    @staticmethod
    def _section_high_risk(report: AuditReport, _a):
        """第5章：高风险代码"""
        MarkdownReporter._sec("五、高风险代码模式", _a)
        _a("")

        if report.high_risk_files:
            for f in report.high_risk_files:
                _a(f"### [{f.risk_level}] {f.class_name}")
                _a(f"- 路径：`{f.path}`")
                _a(f"- 检测到的模式：")
                for fw in f.detected_frameworks:
                    rule = FRAMEWORK_PATTERNS.get(fw, {})
                    _a(f"  - `{fw}` — {rule.get('description', '')}")
                for reason in f.risk_reasons:
                    _a(f"  - ⚠️ {reason}")
                _a("")
        else:
            _a("> ✅ 项目代码中未发现高风险代码模式（如命令执行、SpEL 注入、JNDI 查询等）。")
            _a("")

    @staticmethod
    def _section_cve(report: AuditReport, _a):
        """第6章：已知 CVE 漏洞匹配"""
        MarkdownReporter._sec("六、已知 CVE 漏洞匹配", _a)
        _a("")

        cves = CVEMatcher_dedup(report.cve_matches)
        if not cves:
            _a("> 未匹配到已知 CVE。请确认：")
            _a("> 1. BOOT-INF/lib 或 pom.xml 是否在扫描范围内")
            _a("> 2. 嵌入式 CVE 数据库是否需要更新（修改 `lib/rules.py` 中的 `EMBEDDED_CVE_DB`）")
            _a("")
            return

        _a(f"发现 **{len(cves)}** 个已知 CVE 漏洞：")
        _a("")
        _a("| 严重程度 | CVE 编号 | 组件@版本 | 描述 |")
        _a("|---------|---------|----------|------|")

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        for cve in sorted(cves, key=lambda x: sev_order.get(x.severity, 9)):
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡",
                    "LOW": "🟢"}.get(cve.severity, "⚪")
            _a(f"| {icon} **{cve.severity}** | {cve.cve_id} | `{cve.component}@{cve.version}` | {cve.description} |")
        _a("")

    @staticmethod
    def _section_config(report: AuditReport, _a):
        """第7章：配置安全分析"""
        MarkdownReporter._sec("七、配置安全分析", _a)
        _a("")

        if not report.config_issues:
            _a("> 未发现明显配置安全风险。")
            _a("")
            return

        for issue in report.config_issues:
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡",
                    "LOW": "🟢"}.get(issue.severity, "⚪")
            _a(f"### {icon} [{issue.severity}] {issue.description}")
            _a(f"- 文件：`{issue.file_path}`")
            _a(f"- 详情：{issue.detail}")
            _a("")

    @staticmethod
    def _section_exploit_chains(report: AuditReport, _a):
        """第8章：攻击利用链分析"""
        MarkdownReporter._sec("八、攻击利用链分析", _a)
        _a("")

        chains = report.exploit_chains
        if not chains:
            _a("> 攻击链规则库已加载，但未匹配到任何攻击链。")
            _a("> 请确认 rules.py 中的 EXPLOIT_CHAIN_RULES 是否需要更新。")
            _a("")
            return

        exploitable = [c for c in chains if c.exploitable]
        partial = [c for c in chains if not c.exploitable and any(p.met for p in c.prerequisites)]
        not_applicable = [c for c in chains if not c.exploitable and not any(p.met for p in c.prerequisites)]

        _a(f"### 总览")
        _a(f"- 🔴 完全可利用: **{len(exploitable)}** 条")
        _a(f"- 🟡 部分满足: **{len(partial)}** 条")
        _a(f"- ⚪ 不适用: **{len(not_applicable)}** 条")
        _a("")

        # 先列出完全可利用的
        if exploitable:
            _a(f"### 🔴 完全可利用的攻击链（{len(exploitable)} 条）")
            _a("")
            _a("> ⚠️ 以下攻击链的所有前提条件均已满足，存在**立即被利用**的风险！")
            _a("")
            for chain in exploitable:
                MarkdownReporter._render_chain(chain, "exploitable", _a)
                _a("---")
                _a("")

        # 部分满足的
        if partial:
            _a(f"### 🟡 部分满足的攻击链（{len(partial)} 条）")
            _a("")
            _a("> 以下攻击链的部分前提条件满足，需关注是否会因配置变更而变得完全可利用。")
            _a("")
            for chain in partial:
                MarkdownReporter._render_chain(chain, "partial", _a)
                _a("---")
                _a("")

        # 不适用
        if not_applicable:
            _a(f"### ⚪ 不适用的攻击链（{len(not_applicable)} 条）")
            _a("")
            _a("<details>")
            _a("<summary>展开查看不适用的攻击链</summary>")
            _a("")
            for chain in not_applicable:
                _a(f"- **{chain.name}** — {chain.description[:80]}...")
            _a("")
            _a("</details>")
            _a("")

    @staticmethod
    def _render_chain(chain: ExploitChain, status: str, _a):
        """渲染单条攻击链"""
        icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(chain.severity, "⚪")
        cat_labels = {"RCE": "远程代码执行", "INFO_LEAK": "信息泄露",
                      "PRIV_ESC": "权限提升", "SSRF": "SSRF 服务端请求伪造",
                      "DOS": "拒绝服务"}

        _a(f"#### {icon} [{chain.severity}] {chain.name}")
        _a("")
        _a(f"- **攻击类别**: {cat_labels.get(chain.category, chain.category)}")
        _a(f"- **可利用状态**: {'🔴 完全可用' if chain.exploitable else '🟡 部分满足'}")
        _a(f"- **概述**: {chain.description}")
        _a("")

        # 先决条件表
        _a("**先决条件**:")
        _a("")
        _a("| 状态 | 条件 | 详情 |")
        _a("|------|------|------|")
        for preq in chain.prerequisites:
            status_icon = "✅" if preq.met else "❌"
            _a(f"| {status_icon} | {preq.name} | {preq.detail} |")
        _a("")

        # 利用步骤
        if chain.exploit_steps and chain.exploitable:
            _a("**利用步骤**:")
            _a("")
            for step in chain.exploit_steps:
                _a(f"{step}  ")
            _a("")

        # 参考资料
        if chain.references:
            _a("**参考资料**:")
            for ref in chain.references:
                _a(f"- [{ref}]({ref})")
            _a("")

    @staticmethod
    def _section_exploit_methods(report: AuditReport, _a):
        """第9章：攻击方式详细分析"""
        MarkdownReporter._sec("九、攻击方式详细分析", _a)
        _a("")

        # 仅对可利用的攻击链展示详细攻击方式
        exploitable = [c for c in report.exploit_chains if c.exploitable]
        if not exploitable:
            _a("> 无可利用的攻击链，跳过攻击方式详细分析。")
            _a("")
            return

        for chain in exploitable:
            if not chain.exploit_detail:
                continue
            icon = {"CRITICAL": "🔴", "HIGH": "🟠"}.get(chain.severity, "🟡")
            _a(f"### {icon} {chain.name}")
            _a("")
            # 按段落渲染 exploit_detail
            for para in chain.exploit_detail.split('\n\n'):
                para = para.strip()
                if not para:
                    continue
                # 代码块
                if para.startswith('```'):
                    # 累积代码块直到结束
                    _a(para)
                elif '```' in para:
                    _a(para)
                # 表格
                elif para.startswith('|'):
                    _a(para)
                # 标题 (以 ** 开头的)
                elif para.startswith('**') and para.endswith('**'):
                    _a(f"**{para.strip('*')}**  ")
                # 列表
                elif para.startswith('- '):
                    for line in para.split('\n'):
                        _a(f"{line}  ")
                # 普通段落
                else:
                    _a(f"{para}  ")
                _a("")

    @staticmethod
    def _section_summary(report: AuditReport, _a):
        """第10章：审计总结"""
        MarkdownReporter._sec("十、审计总结", _a)
        _a("")

        n_project = len(report.project_files)
        n_lib = len(report.library_summaries)
        n_attack = len(report.attack_surface)
        n_cve = len(CVEMatcher_dedup(report.cve_matches))
        n_config = len(report.config_issues)
        n_high = len(report.high_risk_files)
        n_chain_exploitable = sum(1 for c in report.exploit_chains if c.exploitable)

        _a("| 维度 | 数量 | 说明 |")
        _a("|------|------|------|")
        _a(f"| 项目自身代码 | {n_project} 文件 | 需要重点审计的代码 |")
        _a(f"| 第三方依赖库 | {n_lib} 个 | 运行时依赖的第三方组件 |")
        _a(f"| 攻击面组件 | {n_attack} 个 | 对外暴露的 HTTP/服务端点 |")
        _a(f"| 高风险文件 | {n_high} 个 | 包含危险代码模式的文件 |")
        _a(f"| CVE 漏洞 | {n_cve} 个 | 版本匹配到的已知漏洞 |")
        _a(f"| 配置风险 | {n_config} 项 | 配置文件中的安全风险 |")
        _a(f"| 可利用攻击链 | {n_chain_exploitable} 条 | 前提条件完全满足的攻击链 |")
        _a("")

        _a("### 审计优先级建议")
        _a("")
        priority = 1
        if n_chain_exploitable > 0:
            _a(f"{priority}. **攻击链修复** — 存在 {n_chain_exploitable} 条完全可利用的攻击链，优先阻断")
            priority += 1
        if n_cve > 0:
            _a(f"{priority}. **CVE 漏洞修复** — 优先修复 CRITICAL 和 HIGH 级别的 CVE")
            priority += 1
        if n_config > 0:
            _a(f"{priority}. **配置安全加固** — 关闭不必要的端点暴露，添加认证")
            priority += 1
        if n_attack > 0:
            _a(f"{priority}. **攻击面审查** — 逐一审查对外暴露的接口实现")
            priority += 1
        if n_project > 0:
            _a(f"{priority}. **项目代码审计** — 人工审查项目自身代码逻辑")
            priority += 1
        _a(f"{priority}. **依赖升级** — 定期升级第三方依赖至安全版本")
        _a("")


def CVEMatcher_dedup(matches: List[CVEMatch]) -> List[CVEMatch]:
    """CVE 列表去重"""
    seen = set()
    unique = []
    for m in matches:
        key = (m.cve_id, m.component)
        if key not in seen:
            seen.add(key)
            unique.append(m)
    return unique


# ============================================================
# 终端报告生成器 (保持原有的彩色输出)
# ============================================================
class TerminalReporter:
    """生成终端彩色报告 (向后兼容)"""

    @staticmethod
    def generate(report: AuditReport):
        """输出到 stdout"""
        _p = print

        _p(_c("=" * 72, Color.BOLD))
        _p(_c("  Java 源码安全审计报告", Color.BOLD + Color.CYAN))
        _p(_c("=" * 72, Color.BOLD))
        _p(f"  扫描时间: {report.scan_time}")
        _p(f"  源码目录: {report.source_dir}")
        _p(f"  总文件数: {_c(str(report.total_files), Color.CYAN)}")
        _p(f"  总大小:   {_c(f'{report.total_size_mb:.1f} MB', Color.CYAN)}")
        _p()

        # 简要摘要
        n_proj = len(report.project_files)
        n_lib = len(report.library_summaries)
        n_attack = len(report.attack_surface)
        n_cve = len(CVEMatcher_dedup(report.cve_matches))
        n_config = len(report.config_issues)
        n_chain_exploitable = sum(1 for c in report.exploit_chains if c.exploitable)

        _p(f"  {_c('项目代码', Color.GREEN)}: {n_proj} 文件  "
           f"{_c('第三方库', Color.YELLOW)}: {n_lib} 个  "
           f"{_c('攻击面', Color.RED)}: {n_attack} 个  "
           f"{_c('CVE', Color.RED)}: {n_cve} 个  "
           f"{_c('配置风险', Color.YELLOW)}: {n_config} 项  "
           f"{_c('攻击链', Color.BG_RED)}: {n_chain_exploitable} 条")
        _p()
        _p(f"  {_c('[+]', Color.GREEN)} 完整报告请使用 -o report.md 生成 Markdown 文件")
        _p(_c("=" * 72, Color.BOLD))


# ============================================================
# JSON 报告生成器
# ============================================================
class JSONReporter:
    """生成 JSON 格式报告 (供程序化处理)"""

    @staticmethod
    def generate(report: AuditReport, output_path: str):
        data = {
            "scan_info": {
                "scan_time": report.scan_time,
                "source_dir": report.source_dir,
                "total_files": report.total_files,
                "total_size_mb": round(report.total_size_mb, 2),
            },
            "project_code": {
                "file_count": len(report.project_files),
                "files": [JSONReporter._file_to_dict(f) for f in sorted(report.project_files, key=lambda x: x.path)]
            },
            "libraries": [
                {"name": l.name, "file_count": l.file_count, "size_bytes": l.total_size}
                for l in report.library_summaries
            ],
            "attack_surface": [JSONReporter._file_to_dict(f) for f in report.attack_surface],
            "cve_matches": [
                {"cve_id": c.cve_id, "component": c.component,
                 "version": c.version, "severity": c.severity, "description": c.description}
                for c in CVEMatcher_dedup(report.cve_matches)
            ],
            "config_issues": [
                {"file": i.file_path, "severity": i.severity,
                 "description": i.description, "detail": i.detail}
                for i in report.config_issues
            ],
            "entry_points": report.entry_points,
        }
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False, default=str)

    @staticmethod
    def _file_to_dict(f: JavaFileInfo) -> dict:
        return {
            "path": f.path,
            "package": f.package,
            "class_name": f.class_name,
            "class_type": f.class_type,
            "annotations": f.annotations,
            "extends": f.extends_list,
            "implements": f.implements_list,
            "frameworks": f.detected_frameworks,
            "risk_level": f.risk_level,
            "risk_reasons": f.risk_reasons,
        }
