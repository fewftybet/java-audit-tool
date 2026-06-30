"""
Java 源码解析模块 —— 使用正则表达式提取结构信息

设计约束：
- 不依赖 javalang 等外部解析库，纯正则实现
- 适用于反编译代码 (JADX / CFR 等输出)
- 容错处理，解析失败返回 None 而非抛异常
"""
import os
import re
from typing import List, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from .models import JavaFileInfo, ApiEndpoint
from .rules import FRAMEWORK_PATTERNS


class JavaParser:
    """基于正则的 Java 源码解析器"""

    # 预编译正则
    RE_PACKAGE = re.compile(r'^\s*package\s+([\w.]+)\s*;', re.MULTILINE)
    RE_IMPORT = re.compile(r'^import\s+(static\s+)?([\w.]+)(\.\*)?\s*;', re.MULTILINE)
    RE_CLASS = re.compile(
        r'(?:@[\w.]+(?:\s*\([^)]*\))?\s*)*'
        r'(?:public\s+|private\s+|protected\s+)?'
        r'(?:abstract\s+|final\s+)?'
        r'(?:class|interface|enum|@interface)\s+(\w+)',
        re.MULTILINE
    )
    RE_ANNOTATION = re.compile(r'@(\w+(?:\.\w+)*)(?:\s*\([^)]*\))?')
    RE_EXTENDS = re.compile(r'extends\s+([\w.<>,\s?]+?)(?:\s+implements|\{)', re.MULTILINE)
    RE_IMPLEMENTS = re.compile(r'implements\s+([\w.<>,\s?]+?)(?:\s*\{)', re.MULTILINE)
    RE_JADX_MARKER = re.compile(r'JADX INFO', re.IGNORECASE)
    RE_LINE_COMMENT = re.compile(r'//.*$', re.MULTILINE)
    RE_BLOCK_COMMENT = re.compile(r'/\*.*?\*/', re.DOTALL)

    # API 路径提取正则
    # 匹配 @XxxMapping("/path") 或 @XxxMapping(value="/path") 或 @XxxMapping(path="/path")
    RE_MAPPING = re.compile(
        r'@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*\(([^)]*)\)',
        re.MULTILINE | re.DOTALL
    )
    # 从注解参数中提取路径字符串: value="/path", path="/path", "/path"
    RE_PATH_VALUE = re.compile(r'(?:value|path)\s*=\s*"([^"]*)"')
    RE_PATH_BARE = re.compile(r'^\s*"([^"]*)"')

    # HTTP 方法映射
    HTTP_METHOD_MAP = {
        "GetMapping": "GET",
        "PostMapping": "POST",
        "PutMapping": "PUT",
        "DeleteMapping": "DELETE",
        "PatchMapping": "PATCH",
        "RequestMapping": "ANY",
    }

    # Spring 注解短名 → 全限定名映射 (用于 import 匹配)
    SHORT_ANNOTATION_MAP = {
        "SpringBootApplication": "org.springframework.boot.autoconfigure.SpringBootApplication",
        "RestController": "org.springframework.web.bind.annotation.RestController",
        "Controller": "org.springframework.stereotype.Controller",
        "Service": "org.springframework.stereotype.Service",
        "Repository": "org.springframework.stereotype.Repository",
        "Component": "org.springframework.stereotype.Component",
        "Configuration": "org.springframework.context.annotation.Configuration",
        "Bean": "org.springframework.context.annotation.Bean",
        "EnableDiscoveryClient": "org.springframework.cloud.client.discovery.EnableDiscoveryClient",
        "EnableFeignClients": "org.springframework.cloud.openfeign.EnableFeignClients",
        "RequestMapping": "org.springframework.web.bind.annotation.RequestMapping",
        "GetMapping": "org.springframework.web.bind.annotation.GetMapping",
        "PostMapping": "org.springframework.web.bind.annotation.PostMapping",
        "PutMapping": "org.springframework.web.bind.annotation.PutMapping",
        "DeleteMapping": "org.springframework.web.bind.annotation.DeleteMapping",
        "ExceptionHandler": "org.springframework.web.bind.annotation.ExceptionHandler",
        "ControllerAdvice": "org.springframework.web.bind.annotation.ControllerAdvice",
        "EventListener": "org.springframework.context.event.EventListener",
        "Scheduled": "org.springframework.scheduling.annotation.Scheduled",
        "EnableScheduling": "org.springframework.scheduling.annotation.EnableScheduling",
    }

    @classmethod
    def parse_file(cls, filepath: str) -> Optional[JavaFileInfo]:
        """解析单个 .java 文件，失败返回 None"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
        except Exception:
            return None

        info = JavaFileInfo(path=filepath)
        info.file_size = os.path.getsize(filepath)
        info.line_count = content.count('\n')
        info.has_source_annotation = bool(cls.RE_JADX_MARKER.search(content))

        # 移除注释，保留注解和字符串
        clean = cls.RE_LINE_COMMENT.sub('', content)
        clean = cls.RE_BLOCK_COMMENT.sub('', clean)

        # 1) package
        m = cls.RE_PACKAGE.search(clean)
        if m:
            info.package = m.group(1)

        # 2) imports
        imports = set()
        for m in cls.RE_IMPORT.finditer(clean):
            imp = m.group(2)
            imports.add(imp)
            # 添加所有父包，方便模糊匹配
            parts = imp.split('.')
            for i in range(len(parts), 0, -1):
                imports.add('.'.join(parts[:i]))
        info.imports = sorted(imports, key=len)

        # 3) class 声明
        class_match = cls.RE_CLASS.search(clean)
        if class_match:
            info.class_name = class_match.group(1)
            line = class_match.group(0)
            if 'interface' in line.split() and not line.split()[0].startswith('@'):
                info.class_type = 'interface'
            elif 'enum' in line.split():
                info.class_type = 'enum'
            elif '@interface' in line:
                info.class_type = 'annotation'
            else:
                info.class_type = 'class'

        # 4) 类级别注解
        if info.class_name:
            keyword_map = {'class': 'class', 'interface': 'interface',
                          'enum': 'enum', 'annotation': '@interface'}
            kw = keyword_map.get(info.class_type, 'class')
            idx = clean.find(f'{kw} {info.class_name}')
            if idx > 0:
                pre = clean[max(0, idx - 500):idx]
                for m in cls.RE_ANNOTATION.finditer(pre):
                    info.annotations.append(m.group(1))

        # 5) extends
        m = cls.RE_EXTENDS.search(clean)
        if m:
            info.extends_list = [e.strip() for e in m.group(1).split(',') if e.strip()]

        # 6) implements
        m = cls.RE_IMPLEMENTS.search(clean)
        if m:
            info.implements_list = [i.strip() for i in m.group(1).split(',') if i.strip()]

        # 7) 方法级注解
        seen = set(info.annotations)
        for m in cls.RE_ANNOTATION.finditer(clean):
            ann = m.group(1)
            if ann not in seen and ann not in {
                'Override', 'SuppressWarnings', 'Deprecated', 'SafeVarargs'
            }:
                info.method_annotations.append(ann)

        # 8) 框架组件检测
        cls._detect_components(info)
        # 9) 风险评估
        cls._assess_risk(info)
        # 10) API 路径提取
        cls._extract_api_paths(info, clean)

        return info

    @classmethod
    def parse_batch(cls, paths: List[str], workers: int = 4,
                    progress_cb=None) -> List[JavaFileInfo]:
        """
        并行解析多个文件

        Args:
            paths: 文件路径列表
            workers: 并行线程数
            progress_cb: 进度回调 (completed, total) -> None
        """
        results = []
        total = len(paths)
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {executor.submit(cls.parse_file, p): p for p in paths}
            completed = 0
            for future in as_completed(futures):
                r = future.result()
                if r:
                    results.append(r)
                completed += 1
                if progress_cb:
                    progress_cb(completed, total)
        return results

    @classmethod
    def _extract_api_paths(cls, info: JavaFileInfo, content: str):
        """提取 API 路径 (类级前缀 + 方法级路径)"""
        # 1) 提取类级前缀 @RequestMapping("/prefix")
        class_prefix = ""
        if info.annotations:
            for ann in info.annotations:
                if ann in ("RequestMapping", "GetMappings", "PostMappings"):
                    # 从原始内容中提取类注解路径
                    prefix = cls._find_class_prefix(content, ann)
                    if prefix:
                        class_prefix = prefix
                        info.api_paths.append(prefix)  # 也记录类级路径
                        info.api_methods.append("CLASS_PREFIX")
                        break

        # 2) 提取方法级映射注解
        for m in cls.RE_MAPPING.finditer(content):
            ann_type = m.group(1)
            args = m.group(2)

            paths = cls._parse_mapping_args(args)
            http_method = cls.HTTP_METHOD_MAP.get(ann_type, "ANY")

            for path in paths:
                # 拼接完整路径
                full_path = cls._join_paths(class_prefix, path)
                info.api_paths.append(full_path)
                info.api_methods.append(http_method)

    @classmethod
    def _find_class_prefix(cls, content: str, ann_name: str) -> str:
        """从原始内容中提取类级别 @RequestMapping 的路径"""
        # 在类声明前查找注解
        idx = content.find(f'class {cls._last_class_name}')
        if idx < 0:
            return ""
        pre = content[max(0, idx - 800):idx]
        # 找 @RequestMapping 或 @XxxMapping
        pattern = rf'@{ann_name}\s*\(([^)]*)\)'
        match = re.search(pattern, pre, re.DOTALL)
        if not match:
            return ""
        paths = cls._parse_mapping_args(match.group(1))
        return paths[0] if paths else ""

    _last_class_name = ""  # 临时变量：传递类名给 _find_class_prefix

    @classmethod
    def _parse_mapping_args(cls, args: str) -> List[str]:
        """从注解参数中提取路径列表: @XxxMapping(value="/a", path="/b") 或 @XxxMapping("/c")"""
        paths = []

        # 先尝试带键的: value="/path" 或 path="/path"
        for m in cls.RE_PATH_VALUE.finditer(args):
            paths.append(m.group(1))

        if paths:
            return paths

        # 再尝试裸字符串: "/path"
        m = cls.RE_PATH_BARE.search(args)
        if m:
            paths.append(m.group(1))
            return paths

        # 尝试不带括号的裸字符串 (反编译可能遗失括号)
        bare = args.strip()
        if bare.startswith('"'):
            end = bare.find('"', 1)
            if end > 0:
                paths.append(bare[1:end])

        return paths

    @classmethod
    def _join_paths(cls, prefix: str, path: str) -> str:
        """拼接类级前缀和方法级路径"""
        p = prefix.rstrip('/')
        s = path.lstrip('/')
        if not p:
            return '/' + s if not s.startswith('/') else s
        if not s:
            return p if p.startswith('/') else '/' + p
        return f"{p}/{s}"

    @classmethod
    def extract_all_api_endpoints(cls, parsed_files: List[JavaFileInfo]) -> List[ApiEndpoint]:
        """从所有已解析文件中提取完整 API 端点列表"""
        endpoints = []
        for f in parsed_files:
            if not f.api_paths:
                continue
            # 分离类级前缀和真正的 API 路径
            for i, path in enumerate(f.api_paths):
                method = f.api_methods[i] if i < len(f.api_methods) else "ANY"
                if method == "CLASS_PREFIX":
                    continue  # 跳过类级前缀本身
                endpoints.append(ApiEndpoint(
                    path=path,
                    http_method=method,
                    class_name=f.class_name,
                    source_file=f.path,
                    risk_level=f.risk_level,
                ))
        return endpoints

    # ===== 内部方法 =====

    @classmethod
    def _detect_components(cls, info: JavaFileInfo):
        """检测运行时组件类型"""
        all_ann = set(info.annotations + info.method_annotations)
        all_imp = set(info.imports)
        all_impl = set(info.implements_list)
        all_ext = set(info.extends_list)

        for name, rules in FRAMEWORK_PATTERNS.items():
            if cls._match_rules(name, rules, all_ann, all_imp, all_impl, all_ext):
                info.detected_frameworks.append(name)

    @classmethod
    def _match_rules(cls, name: str, rules: dict,
                     annotations: set, imports: set,
                     implements: set, extends: set) -> bool:
        """检查是否匹配某组件规则"""
        # 注解匹配 (支持短名)
        if "annotations" in rules:
            for ann in rules["annotations"]:
                if ann in annotations:
                    return True
                # 短名 → 全限定名
                full = cls.SHORT_ANNOTATION_MAP.get(ann, "")
                if full and full in imports:
                    return True

        # implements 匹配
        if "implements" in rules:
            for impl in rules["implements"]:
                for ai in implements:
                    if impl in ai or ai.endswith('.' + impl):
                        return True

        # extends 匹配
        if "extends" in rules:
            for ext in rules["extends"]:
                for ae in extends:
                    if ext in ae or ae.endswith('.' + ext):
                        return True

        # imports 匹配
        if "imports" in rules:
            for imp in rules["imports"]:
                if imp in imports:
                    return True

        # 正则模式匹配 (需要访问文件内容)
        # patterns 匹配在规则中有 patterns 字段时不起作用，
        # 因为这里无法访问原始文件内容。保留接口供未来扩展。
        return False

    @classmethod
    def _assess_risk(cls, info: JavaFileInfo):
        """评估风险等级"""
        scores = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        max_s = 0
        reasons = []
        for fw in info.detected_frameworks:
            rule = FRAMEWORK_PATTERNS.get(fw, {})
            risk = rule.get("risk", "INFO")
            s = scores.get(risk, 0)
            if s > max_s:
                max_s = s
                info.risk_level = risk
            if risk in ("HIGH", "CRITICAL"):
                reasons.append(f"[{fw}] {rule.get('description', '')}")
        info.risk_reasons = reasons
