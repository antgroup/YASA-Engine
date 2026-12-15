"""
路径处理工具类，主要用于转换绝对路径和相对路径
"""

import functools
import os
from pathlib import Path
from yasa_mcp.core import exceptions


def get_relative_path(abs_path, base_dir):
    """
    获取相对路径
    :param abs_path: 绝对路径
    :param base_dir: 基准目录
    :return: 相对路径
    """
    return abs_path.replace(base_dir, '')


def get_abs_path(rel_path, base_dir):
    """
    获取绝对路径
    :param rel_path: 相对路径
    :param base_dir: 基准目录
    :return: 绝对路径
    """
    return base_dir + rel_path


def validate_path(path_to_validate: Path) -> Path:
    """
    校验路径是否存在
    :param path_to_validate:
    :return: Path
    """

    if not path_to_validate.is_absolute():
        raise exceptions.PathNotAbsoluteError(f"Path {path_to_validate} is not absolute")

    if not path_to_validate.exists():
        raise exceptions.FileNotFoundError(f"Path {path_to_validate} does not exist")

    return path_to_validate.resolve()


@functools.lru_cache(maxsize=1024)
def get_relative_path_by_appname(target_path: str | Path, project_path: str | Path) -> Path:
    """
    优先按完整的项目根目录计算相对路径，避免与同名的上级目录混淆。
    对于其他工作区生成的路径，回退到按项目名截取；找不到项目名则保留原路径。

    例如:
    project_path = "/Users/admin/workspace/my-app"
    target_path = "/Users/admin/workspace/my-app/src/main.java"
    appname = "my-app"
    返回: "src/main.java" (注意：这里返回的是 appname 之后的路径)

    特殊情况:
    target_path = "/other/path/my-app/src/test.java"
    project_path = "/workspace/my-app"
    返回: "src/test.java" (只要路径中包含 appname，就截取其后部分)
    """
    p_target = Path(target_path)
    p_project = Path(project_path)

    if p_target.is_relative_to(p_project):
        return p_target.relative_to(p_project)

    # 分析结果可能来自另一个工作区，沿用按项目名截取的规则。
    if p_project.name in p_target.parts:
        idx = p_target.parts.index(p_project.name)
        return Path(*p_target.parts[idx + 1:])
    return target_path


def ensure_path(path_to_ensure: Path) -> Path:
    """
    确保路径存在，如果不存在则创建
    :param path_to_ensure:
    :return: Path
    """

    if not path_to_ensure.exists():
        path_to_ensure.mkdir(parents=True, exist_ok=True)

    return path_to_ensure.resolve()
