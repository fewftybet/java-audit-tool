"""
数据模型定义 —— 所有模块共享的数据结构
"""
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional


@dataclass
class JavaFileInfo:
    """单个 Java 源文件的解析结果"""
    path: str
    package: str = ""
    imports: List[str] = field(default_factory=list)
    class_name: str = ""
    class_type: str = ""                    # class / interface / enum / annotation
    annotations: List[str] = field(default_factory=list)
    extends_list: List[str] = field(default_factory=list)
    implements_list: List[str] = field(default_factory=list)
    method_annotations: List[str] = field(default_factory=list)
    # 分类结果
    is_project_code: bool = False
    library_name: str = ""
    # 安全分析结果
    detected_frameworks: List[str] = field(default_factory=list)
    risk_level: str = "INFO"               # CRITICAL / HIGH / MEDIUM / LOW / INFO
    risk_reasons: List[str] = field(default_factory=list)
    # API 端点
    api_paths: List[str] = field(default_factory=list)     # 提取的 API 路径
    api_methods: List[str] = field(default_factory=list)    # HTTP 方法
    # 元数据
    has_source_annotation: bool = False    # 反编译标记 (JADX INFO 等)
    file_size: int = 0
    line_count: int = 0


@dataclass
class PackageInfo:
    """包级别统计信息"""
    name: str
    file_count: int = 0
    total_size: int = 0
    classification: str = "UNKNOWN"        # PROJECT / LIBRARY / FRAMEWORK / JDK / UNKNOWN
    library_name: str = ""
    child_packages: List[str] = field(default_factory=list)


@dataclass
class LibrarySummary:
    """第三方库汇总信息"""
    name: str
    file_count: int = 0
    total_size: int = 0
    packages: List[str] = field(default_factory=list)


@dataclass
class CVEMatch:
    """CVE 漏洞匹配结果"""
    component: str
    version: str
    cve_id: str
    description: str
    severity: str                          # CRITICAL / HIGH / MEDIUM / LOW


@dataclass
class ApiEndpoint:
    """API 接口端点"""
    path: str                              # 完整 URL 路径
    http_method: str                       # GET / POST / PUT / DELETE / PATCH / REQUEST
    class_name: str                        # 所在类名
    source_file: str                       # 源文件路径
    risk_level: str = "INFO"               # 风险等级
    is_inferred: bool = False              # 是否由配置推断（非源码提取）


@dataclass
class ConfigIssue:
    """配置文件中的安全风险"""
    file_path: str
    severity: str
    description: str
    detail: str = ""


@dataclass
class PrerequisiteItem:
    """攻击链前置条件"""
    name: str                              # 条件名称
    met: bool = False                      # 是否满足
    detail: str = ""                       # 满足/不满足的详细说明
    severity: str = "INFO"                 # 条件本身的严重程度


@dataclass
class ExploitChain:
    """攻击利用链"""
    chain_id: str                          # 唯一标识
    name: str                              # 攻击链名称
    severity: str                          # CRITICAL / HIGH / MEDIUM / LOW
    category: str                          # RCE / INFO_LEAK / PRIV_ESC / SSRF / DOS
    description: str                       # 攻击链概述
    exploitable: bool = False              # 是否所有前提条件都满足
    prerequisites: List[PrerequisiteItem] = field(default_factory=list)
    exploit_steps: List[str] = field(default_factory=list)       # 利用步骤
    exploit_detail: str = ""                                        # 利用方式详细说明
    mitigation: str = ""                                             # 修复建议
    references: List[str] = field(default_factory=list)             # 参考资料


@dataclass
class ComponentInfo:
    """运行时组件信息"""
    category: str                          # 组件类别
    description: str
    risk: str
    classes: List[str] = field(default_factory=list)


@dataclass
class AuditReport:
    """完整审计报告 —— 各模块产出的数据聚合体"""
    scan_time: str = ""
    source_dir: str = ""
    config_dir: str = ""
    total_files: int = 0
    total_size_mb: float = 0.0

    # 项目结构
    project_files: List[JavaFileInfo] = field(default_factory=list)
    library_summaries: List[LibrarySummary] = field(default_factory=list)

    # 运行时组件
    components: List[ComponentInfo] = field(default_factory=list)

    # 攻击面
    attack_surface: List[JavaFileInfo] = field(default_factory=list)
    entry_points: List[str] = field(default_factory=list)

    # 风险
    high_risk_files: List[JavaFileInfo] = field(default_factory=list)
    cve_matches: List[CVEMatch] = field(default_factory=list)
    config_issues: List[ConfigIssue] = field(default_factory=list)

    # 攻击利用链
    exploit_chains: List[ExploitChain] = field(default_factory=list)

    # API 端点
    api_endpoints: List[ApiEndpoint] = field(default_factory=list)
