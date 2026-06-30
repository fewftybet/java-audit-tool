"""
CVE 匹配模块 —— 从 jar 文件名 / pom.xml 提取版本号并匹配已知 CVE
"""
import re
from pathlib import Path
from typing import List

from .models import CVEMatch
from .rules import EMBEDDED_CVE_DB


class CVEMatcher:
    """版本号 → CVE 匹配器"""

    RE_JAR_VERSION = re.compile(r'(.+?)-(\d+\.\d+(?:\.\d+)*(?:\.\w+)?)\.jar')

    @staticmethod
    def match_from_jars(lib_dir: Path) -> List[CVEMatch]:
        """从 BOOT-INF/lib 目录中的 jar 文件名提取版本并匹配 CVE"""
        if not lib_dir or not lib_dir.exists():
            return []
        results = []
        for jar in lib_dir.glob("*.jar"):
            m = CVEMatcher.RE_JAR_VERSION.match(jar.name)
            if m:
                component = m.group(1)
                version = m.group(2)
                results.extend(CVEMatcher._check(component, version))
        return results

    @staticmethod
    def match_from_pom(pom_paths: List[str]) -> List[CVEMatch]:
        """从 pom.xml 提取依赖版本并匹配 CVE"""
        results = []
        dep_re = re.compile(
            r'<dependency>\s*'
            r'<groupId>[^<]+</groupId>\s*'
            r'<artifactId>([^<]+)</artifactId>\s*'
            r'<version>([^<]+)</version>',
        )

        for pom_path in pom_paths[:10]:
            try:
                with open(pom_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                for m in dep_re.finditer(content):
                    artifact = m.group(1)
                    version = m.group(2)
                    if '${' in version:   # 跳过变量引用
                        continue
                    results.extend(CVEMatcher._check(artifact, version))
            except Exception:
                continue
        return results

    @staticmethod
    def deduplicate(matches: List[CVEMatch]) -> List[CVEMatch]:
        """去重：相同 CVE + 相同组件只保留一个"""
        seen = set()
        unique = []
        for m in matches:
            key = (m.cve_id, m.component)
            if key not in seen:
                seen.add(key)
                unique.append(m)
        return unique

    # ===== 内部 =====

    @staticmethod
    def _check(component: str, version: str) -> List[CVEMatch]:
        """检查单个组件版本"""
        results = []
        component_lower = component.lower()
        for entry in EMBEDDED_CVE_DB:
            db_comp, v_range, cve_id, desc, sev = entry
            if db_comp in component_lower or component_lower in db_comp:
                if CVEMatcher._in_range(version, v_range):
                    results.append(CVEMatch(
                        component=component,
                        version=version,
                        cve_id=cve_id,
                        description=desc,
                        severity=sev,
                    ))
        return results

    @staticmethod
    def _in_range(version: str, range_expr: str) -> bool:
        """版本范围匹配"""
        if not version:
            return False
        try:
            for part in [p.strip() for p in range_expr.split(',')]:
                if part.startswith('>='):
                    if CVEMatcher._compare(version, part[2:]) < 0:
                        return False
                elif part.startswith('<='):
                    if CVEMatcher._compare(version, part[2:]) > 0:
                        return False
                elif part.startswith('>'):
                    if CVEMatcher._compare(version, part[1:]) <= 0:
                        return False
                elif part.startswith('<'):
                    if CVEMatcher._compare(version, part[1:]) >= 0:
                        return False
                else:
                    if CVEMatcher._compare(version, part) != 0:
                        return False
            return True
        except Exception:
            return False

    @staticmethod
    def _compare(a: str, b: str) -> int:
        """版本号比较"""
        a_clean = re.sub(r'[^0-9.]', '', a)
        b_clean = re.sub(r'[^0-9.]', '', b)
        try:
            pa = [int(x) for x in a_clean.split('.')]
            pb = [int(x) for x in b_clean.split('.')]
        except ValueError:
            return 0
        while len(pa) < len(pb):
            pa.append(0)
        while len(pb) < len(pa):
            pb.append(0)
        for x, y in zip(pa, pb):
            if x < y:
                return -1
            if x > y:
                return 1
        return 0
