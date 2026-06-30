"""
文件扫描模块 —— 负责收集源码文件和配置文件
"""
import os
from pathlib import Path
from typing import List, Tuple


class Scanner:
    """文件扫描器 —— 收集指定目录下的源码与配置文件"""

    CONFIG_PATTERNS = ['*.yaml', '*.yml', '*.properties', '*.xml', '*.json', '*.conf']

    def __init__(self, source_dir: str, config_dir: str = None):
        """
        Args:
            source_dir: Java 源码根目录
            config_dir: 配置文件目录 (可选, 默认为 source_dir)
        """
        self.source_dir = Path(source_dir)
        self.config_dir = Path(config_dir) if config_dir else self.source_dir

    def scan_java_files(self) -> Tuple[List[str], int, float]:
        """
        扫描所有 .java 文件

        Returns:
            (文件路径列表, 文件总数, 总大小 MB)
        """
        paths = []
        total_size = 0
        for p in self.source_dir.rglob("*.java"):
            paths.append(str(p))
            total_size += os.path.getsize(p)
        total_mb = total_size / (1024 * 1024)
        return paths, len(paths), total_mb

    def scan_config_files(self) -> List[str]:
        """扫描配置文件"""
        result = []
        if not self.config_dir.exists():
            return result
        for pattern in self.CONFIG_PATTERNS:
            for f in self.config_dir.rglob(pattern):
                result.append(str(f))
        return result

    def find_pom_files(self) -> List[str]:
        """
        查找 pom.xml 文件，搜索多个可能的位置:
        1. 源码目录下
        2. 父目录下 (兄弟目录如 resources/)
        3. META-INF/maven/
        """
        result = []
        # 直接搜索
        for base in [self.source_dir, self.source_dir.parent]:
            for pom in base.rglob("pom.xml"):
                result.append(str(pom))
            maven = base / "META-INF" / "maven"
            if maven.exists():
                for pom in maven.rglob("pom.xml"):
                    result.append(str(pom))
        # 兄弟目录
        for sibling in self.source_dir.parent.iterdir():
            if sibling.is_dir() and sibling != self.source_dir:
                for pom in sibling.rglob("pom.xml"):
                    result.append(str(pom))
                maven = sibling / "META-INF" / "maven"
                if maven.exists():
                    for pom in maven.rglob("pom.xml"):
                        result.append(str(pom))
        # 去重
        return list(dict.fromkeys(result))

    def find_lib_dir(self) -> Path:
        """
        查找 BOOT-INF/lib 目录 (Spring Boot 胖 jar 的依赖目录)

        Returns:
            lib 目录的 Path, 不存在则为 None
        """
        candidates = []
        for base in [self.source_dir.parent, self.source_dir]:
            candidates.append(base / "BOOT-INF" / "lib")
            candidates.append(base / "resources" / "BOOT-INF" / "lib")
        for sibling in self.source_dir.parent.iterdir():
            if sibling.is_dir() and sibling != self.source_dir:
                candidates.append(sibling / "BOOT-INF" / "lib")

        for d in candidates:
            if d.exists():
                return d
        return None

    def list_jar_files(self, lib_dir: Path) -> List[str]:
        """列出指定目录下所有 jar 文件"""
        if not lib_dir or not lib_dir.exists():
            return []
        return [str(j) for j in lib_dir.glob("*.jar")]
