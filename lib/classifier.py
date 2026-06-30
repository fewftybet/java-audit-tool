"""
包分类模块 —— 识别项目自身代码 vs 第三方库代码
"""
from collections import defaultdict
from typing import Dict, List, Set, Tuple

from .models import JavaFileInfo, PackageInfo, LibrarySummary
from .rules import KNOWN_LIBRARY_PREFIXES, JDK_PREFIXES, LIBRARY_KEYWORDS


class PackageClassifier:
    """包级分类器 —— 将 Java 包分为 PROJECT / LIBRARY / FRAMEWORK / JDK"""

    def __init__(self):
        self.packages: Dict[str, PackageInfo] = {}

    def classify_all(self, java_files: List[JavaFileInfo]) -> None:
        """
        对所有解析后的 Java 文件进行包级分类，
        结果写入每个文件的 is_project_code 字段和 self.packages。
        """
        if not java_files:
            return

        # 第一步：统计每个包的文件数
        pkg_file_counts = self._count_files_per_package(java_files)

        # 第二步：创建 PackageInfo 并分类
        for f in java_files:
            pkg = f.package
            if pkg not in self.packages:
                cat, lib = self._classify_single(pkg, pkg_file_counts.get(pkg, 0))
                self.packages[pkg] = PackageInfo(
                    name=pkg,
                    classification=cat,
                    library_name=lib,
                )
            self.packages[pkg].file_count += 1
            self.packages[pkg].total_size += f.file_size

        # 第三步：识别项目代码包
        project_pkgs = self._identify_project_packages(pkg_file_counts)

        # 第四步：标记文件
        for f in java_files:
            if f.package in project_pkgs:
                f.is_project_code = True

    def get_project_files(self, java_files: List[JavaFileInfo]) -> List[JavaFileInfo]:
        """返回项目自身代码文件"""
        return [f for f in java_files if f.is_project_code]

    def get_library_summary(self) -> List[LibrarySummary]:
        """返回第三方库汇总"""
        libs = defaultdict(lambda: {"count": 0, "size": 0, "packages": []})
        for pkg_name, pkg_info in self.packages.items():
            if pkg_info.classification in ("LIBRARY", "FRAMEWORK"):
                key = pkg_info.library_name or pkg_name.split('.')[0]
                libs[key]["count"] += pkg_info.file_count
                libs[key]["size"] += pkg_info.total_size
                libs[key]["packages"].append(pkg_name)

        result = []
        for name, data in sorted(libs.items(), key=lambda x: -x[1]["count"]):
            result.append(LibrarySummary(
                name=name,
                file_count=data["count"],
                total_size=data["size"],
                packages=data["packages"][:10],
            ))
        return result

    # ===== 内部方法 =====

    @staticmethod
    def _count_files_per_package(files: List[JavaFileInfo]) -> Dict[str, int]:
        counts = defaultdict(int)
        for f in files:
            counts[f.package] += 1
            parts = f.package.split('.')
            for i in range(1, len(parts) + 1):
                parent = '.'.join(parts[:i])
                if parent not in counts:
                    counts[parent] = 0
                counts[parent] += 1
        return dict(counts)

    @staticmethod
    def _classify_single(package_name: str, file_count: int) -> Tuple[str, str]:
        """分类单个包"""
        if not package_name:
            return ("UNKNOWN", "")

        # JDK
        for prefix in JDK_PREFIXES:
            if package_name.startswith(prefix):
                return ("JDK", "Java 标准库")

        # 已知库前缀 (长前缀优先)
        sorted_keys = sorted(KNOWN_LIBRARY_PREFIXES.keys(), key=len, reverse=True)
        for prefix in sorted_keys:
            if package_name == prefix or package_name.startswith(prefix + "."):
                cat = "FRAMEWORK" if "spring" in prefix.lower() else "LIBRARY"
                return (cat, KNOWN_LIBRARY_PREFIXES[prefix])

        # 包含库关键词
        if any(kw in package_name.lower().split('.') for kw in LIBRARY_KEYWORDS):
            return ("LIBRARY", f"库 (推测): {package_name.split('.')[0]}")

        # 超小包 → 可能是项目代码
        if file_count <= 5:
            return ("PROJECT", "")

        return ("UNKNOWN", "")

    def _identify_project_packages(self, pkg_file_counts: Dict[str, int]) -> Set[str]:
        """
        识别项目代码包

        策略：
        1. 分类器直接标记为 PROJECT 的包
        2. UNKNOWN 包：所在顶级组总文件数 ≤ 10 且无库特征 → PROJECT
        """
        project = set()
        for name, info in self.packages.items():
            if info.classification == "PROJECT":
                project.add(name)

        # 计算顶级组大小
        top_groups = defaultdict(lambda: {"count": 0, "packages": []})
        for name, info in self.packages.items():
            if info.classification not in ("UNKNOWN",):
                continue
            parts = name.split('.')
            top = '.'.join(parts[:2]) if len(parts) >= 2 else parts[0]
            top_groups[top]["count"] += pkg_file_counts.get(name, 0)

        # 判定 UNKNOWN 包
        for name, info in self.packages.items():
            if info.classification != "UNKNOWN":
                continue
            parts = name.split('.')
            top = '.'.join(parts[:2]) if len(parts) >= 2 else parts[0]
            group_count = top_groups.get(top, {}).get("count", 999)
            has_kw = any(kw in name.lower().split('.') for kw in LIBRARY_KEYWORDS)

            if group_count <= 10 and pkg_file_counts.get(name, 0) <= 5 and not has_kw:
                info.classification = "PROJECT"
                project.add(name)

        return project
