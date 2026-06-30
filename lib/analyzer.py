"""
安全分析模块 —— 攻击面检测、组件映射、配置风险分析
"""
from collections import defaultdict
from typing import List, Dict, Set
from pathlib import Path

import re

from .models import JavaFileInfo, ComponentInfo, ConfigIssue, AuditReport, ApiEndpoint
from .rules import (
    FRAMEWORK_PATTERNS,
    ACTUATOR_ENDPOINTS,
    GATEWAY_ACTUATOR_ENDPOINTS,
    NACOS_API_ENDPOINTS,
)


class Analyzer:
    """安全分析器 —— 不修改数据，只对已分类的数据做分析"""

    # 属于攻击面的框架组件
    ATTACK_SURFACE_FRAMEWORKS = {
        "rest_controller", "request_mapping", "actuator_endpoint",
        "gateway_filter", "filter", "interceptor",
    }

    @staticmethod
    def analyze_components(project_files: List[JavaFileInfo]) -> List[ComponentInfo]:
        """
        运行时组件映射 —— 统计项目代码中的各类 Spring 组件

        Returns:
            ComponentInfo 列表，按风险等级排序
        """
        mapping: Dict[str, List[str]] = defaultdict(list)
        for f in project_files:
            for fw in f.detected_frameworks:
                mapping[fw].append(f.class_name)

        result = []
        risk_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        for name, classes in sorted(mapping.items(),
                                     key=lambda x: risk_order.get(
                                         FRAMEWORK_PATTERNS.get(x[0], {}).get("risk", "INFO"), 4)):
            rule = FRAMEWORK_PATTERNS.get(name, {})
            result.append(ComponentInfo(
                category=name,
                description=rule.get("description", name),
                risk=rule.get("risk", "INFO"),
                classes=classes,
            ))
        return result

    @staticmethod
    def analyze_attack_surface(project_files: List[JavaFileInfo]) -> Dict:
        """
        攻击面分析

        Returns:
            {
                "attack_files": [...],     # 暴露的对外的 JavaFileInfo
                "entry_points": [...],      # 入口点描述字符串
            }
        """
        attack_files = []
        entry_points = []

        for f in project_files:
            frameworks = set(f.detected_frameworks)
            if frameworks & Analyzer.ATTACK_SURFACE_FRAMEWORKS:
                attack_files.append(f)
            if "rest_controller" in frameworks or "controller" in frameworks:
                entry_points.append(f"{f.class_name} ({f.package})")

        return {"attack_files": attack_files, "entry_points": entry_points}

    @staticmethod
    def analyze_config_risks(config_files: List[str]) -> List[ConfigIssue]:
        """
        配置文件安全风险分析

        检测项：
        - Actuator 全部端点暴露
        - Gateway Actuator 端点启用 (CVE-2022-22947)
        - Spring Boot Admin 相关配置
        """
        issues = []

        for fpath in config_files:
            path = Path(fpath)
            # 只分析 YAML / Properties
            if not path.suffix.lower() in ('.yaml', '.yml', '.properties'):
                continue

            try:
                with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
            except Exception:
                continue

            # 去除空格便于匹配
            compact = content.replace(' ', '').replace('\t', '')

            # Actuator 全部暴露
            if 'include:"*"' in compact or "include:'*'" in compact:
                issues.append(ConfigIssue(
                    file_path=fpath,
                    severity="HIGH",
                    description="Spring Boot Actuator 所有端点已暴露",
                    detail="management.endpoints.web.exposure.include=* 将暴露 env、heapdump、mappings 等敏感端点，攻击者可获取环境变量、内存转储等信息"
                ))

            # Gateway 端点启用
            if ('endpoint.gateway.enabled:true' in compact or
                    'endpoint.gateway.enabled=true' in compact):
                issues.append(ConfigIssue(
                    file_path=fpath,
                    severity="CRITICAL",
                    description="Gateway Actuator 端点已启用（可能存在 CVE-2022-22947）",
                    detail="Spring Cloud Gateway 3.1.0/3.0.7 以下版本存在 SpEL 注入漏洞，攻击者可通过 /actuator/gateway 端点实现远程代码执行"
                ))

            # 无认证的敏感端点
            if ('sensitive' not in compact.lower() and
                    ('endpoints.web.exposure.include' in compact or
                     'endpoints.web.exposure.include' in content)):
                has_security = 'spring.security' in content or 'security.basic' in content
                if not has_security:
                    issues.append(ConfigIssue(
                        file_path=fpath,
                        severity="MEDIUM",
                        description="Actuator 端点已暴露且未发现安全配置",
                        detail="建议添加 Spring Security 或限制 Actuator 端点访问"
                    ))

        return issues

    @staticmethod
    def get_high_risk_files(project_files: List[JavaFileInfo]) -> List[JavaFileInfo]:
        """筛选高风险文件 (CRITICAL / HIGH)"""
        return [f for f in project_files if f.risk_level in ("HIGH", "CRITICAL")]

    # ================================================================
    # 从配置文件推断框架内置端点 (Actuator / Gateway / Nacos / 路由)
    # ================================================================
    @staticmethod
    def infer_endpoints_from_config(config_files: List[str], lib_summaries: List = None) -> List[ApiEndpoint]:
        """
        从 YAML/Properties 配置文件中推演框架内置的 API 端点。

        推断规则：
        - server.port → 构建 base URL
        - management.endpoints.web.exposure.include=* → 所有 Actuator 端点
        - management.endpoint.gateway.enabled=true → Gateway Actuator 端点
        - 存在 nacos 相关配置/依赖 → Nacos API 端点
        - spring.cloud.gateway.routes → Gateway 用户定义路由

        Returns:
            ApiEndpoint 列表，所有端点的 is_inferred=True
        """
        endpoints: List[ApiEndpoint] = []

        # 解析所有 YAML/Properties 内容，提取配置键值对
        yaml_values: dict = {}       # 扁平化键值
        raw_contents: list = []      # 原始文件内容
        for fpath in config_files:
            path = Path(fpath)
            if path.suffix.lower() not in ('.yaml', '.yml', '.properties'):
                continue
            try:
                with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                raw_contents.append(content)
                Analyzer._parse_yaml_flat(content, yaml_values)
            except Exception:
                continue

        # ── 解析 server.port ──
        port = yaml_values.get("server.port", "8080")
        base = f"http://localhost:{port}"

        # ── 解析 actuator 暴露范围 ──
        include_val = yaml_values.get("management.endpoints.web.exposure.include", "")
        if not include_val:
            # 尝试嵌套格式
            include_val = yaml_values.get("management.endpoints.web.exposure.include", "")

        gateway_enabled = yaml_values.get(
            "management.endpoint.gateway.enabled", "false"
        ).lower() in ("true", "")

        # ── Spring Boot 版本检测 ──
        spring_boot_version = yaml_values.get("spring.boot.version", "")
        has_actuator = (
            "spring-boot-actuator" in spring_boot_version
            or any("actuator" in k.lower() for k in yaml_values)
        )

        # ── 有 Nacos 依赖? ──
        has_nacos_conf = any(
            "nacos" in str(k).lower() or "nacos" in str(v).lower()
            for k, v in yaml_values.items()
        )
        if lib_summaries:
            has_nacos_conf = has_nacos_conf or any(
                "nacos" in (l.name or "").lower() for l in lib_summaries
            )

        # ── 生成 Actuator 端点 ──
        if include_val == "*" or include_val == "*,":
            for ep_path, method, desc, risk in ACTUATOR_ENDPOINTS:
                full_url = f"{base}{ep_path}"
                endpoints.append(ApiEndpoint(
                    path=full_url,
                    http_method=method,
                    class_name=f"Actuator ({desc})",
                    source_file="推断自配置文件 (框架内置)",
                    risk_level=risk,
                    is_inferred=True,
                ))

            # ── Gateway 端点 ──
            if gateway_enabled:
                for ep_path, method, desc, risk in GATEWAY_ACTUATOR_ENDPOINTS:
                    full_url = f"{base}{ep_path}"
                    endpoints.append(ApiEndpoint(
                        path=full_url,
                        http_method=method,
                        class_name=f"GatewayActuator ({desc})",
                        source_file="推断自配置文件 (框架内置)",
                        risk_level=risk,
                        is_inferred=True,
                    ))

        elif include_val:
            # 非 * 但暴露了部分端点：只列出 include 中指定的
            explicit = [e.strip() for e in include_val.replace("'", "").replace('"', "").split(",") if e.strip()]
            all_actuator_by_name = {
                ep_path.rsplit("/", 1)[-1]: (ep_path, method, desc, risk)
                for ep_path, method, desc, risk in ACTUATOR_ENDPOINTS
                if not "/**" in ep_path and ep_path != "/actuator"
            }
            all_actuator_by_name["gateway"] = ("/actuator/gateway", "GET", "Gateway 管理（入口）", "HIGH")
            for ep_name in explicit:
                if ep_name in all_actuator_by_name:
                    ep_path, method, desc, risk = all_actuator_by_name[ep_name]
                    endpoints.append(ApiEndpoint(
                        path=f"{base}{ep_path}",
                        http_method=method,
                        class_name=f"Actuator ({desc})",
                        source_file="推断自配置文件 (框架内置)",
                        risk_level=risk,
                        is_inferred=True,
                    ))
                # gateway 端点
                if ep_name == "gateway" and gateway_enabled:
                    for g_path, method, desc, risk in GATEWAY_ACTUATOR_ENDPOINTS:
                        endpoints.append(ApiEndpoint(
                            path=f"{base}{g_path}",
                            http_method=method,
                            class_name=f"GatewayActuator ({desc})",
                            source_file="推断自配置文件 (框架内置)",
                            risk_level=risk,
                            is_inferred=True,
                        ))

        # ── Nacos 端点 ──
        nacos_addr = yaml_values.get("spring.cloud.nacos.config.server-addr", "")
        if not nacos_addr:
            nacos_addr = yaml_values.get("spring.cloud.nacos.discovery.server-addr", "")
        if nacos_addr:
            nacos_host = nacos_addr.split(":")[0] if ":" in nacos_addr else nacos_addr
            nacos_port = nacos_addr.split(":")[1] if ":" in nacos_addr else "8848"
            nacos_base = f"http://{nacos_host}:{nacos_port}"
            for ep_path, method, desc, risk in NACOS_API_ENDPOINTS:
                endpoints.append(ApiEndpoint(
                    path=f"{nacos_base}{ep_path}",
                    http_method=method,
                    class_name=f"Nacos ({desc})",
                    source_file="推断自配置文件 (框架内置)",
                    risk_level=risk,
                    is_inferred=True,
                ))

        # ── Gateway 用户定义路由 ──
        gateway_routes = Analyzer._extract_gateway_routes_from_yaml(raw_contents)
        for route_path, route_uri, route_id in gateway_routes:
            full_url = f"{base}{route_path}"
            endpoints.append(ApiEndpoint(
                path=full_url,
                http_method="GET",
                class_name=f"GatewayRoute ({route_id})",
                source_file=f"推断自配置 → 转发到 {route_uri}",
                risk_level="MEDIUM",
                is_inferred=True,
            ))

        return endpoints

    @staticmethod
    def _parse_yaml_flat(content: str, result: dict):
        """
        将 YAML 内容解析为扁平化键值对字典。

        支持:
        - 扁平键: server.port: 18888
        - 嵌套键 (缩进):
            management:
              endpoints:
                web.exposure.include: "*"
        """
        lines = content.split('\n')
        prefix_stack = []  # [(indent_level, key_prefix)]

        for line in lines:
            if not line.strip() or line.strip().startswith('#'):
                continue

            # 计算缩进 (2/4空格)
            indent = len(line) - len(line.lstrip())
            stripped = line.lstrip()

            # 键值对
            if ':' in stripped and not stripped.strip().startswith('-'):
                idx = stripped.index(':')
                key = stripped[:idx].strip()
                value = stripped[idx + 1:].strip()

                # 去除引号与行尾注释
                value = value.strip("'\"")
                if '#' in value:
                    value = value[:value.index('#')].strip()

                # 从 prefix_stack 弹出比当前缩进大的
                while prefix_stack and prefix_stack[-1][0] >= indent:
                    prefix_stack.pop()

                if prefix_stack:
                    # 嵌套键
                    parent = prefix_stack[-1][1]
                    # 支持点号路径延续: web.exposure.include → 合并到父级
                    full_key = f"{parent}.{key}"
                else:
                    full_key = key

                # 推入栈
                prefix_stack.append((indent, full_key))

                # 存储值
                if value and not value.startswith('#'):
                    result[full_key] = value

            # 列表项
            elif stripped.startswith('- '):
                # 对于列表，暂不解析完整路径，由 _extract_gateway_routes_from_yaml 专门处理
                pass

    @staticmethod
    def _extract_gateway_routes_from_yaml(raw_contents: list) -> list:
        """
        从 YAML 内容中提取 Gateway 路由定义。

        Returns:
            [(路径, 转发目标 URI, 路由 ID), ...]
        """
        routes = []
        for content in raw_contents:
            # 使用正则提取 gateway.routes 下的路由
            # 匹配模式: - id: xxx\n          uri: yyy\n          predicates:\n            - Path=zzz
            pattern = re.compile(
                r'- id:\s*(\S+).*?'
                r'uri:\s*(\S+).*?'
                r'(?:predicates:.*?)?'
                r'(?:-\s*)?Path\s*=\s*(\S+)',
                re.DOTALL
            )
            for m in pattern.finditer(content):
                route_id = m.group(1)
                route_uri = m.group(2)
                route_path = m.group(3)
                routes.append((route_path, route_uri, route_id))
        return routes
