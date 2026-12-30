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
    计算相对路径。优先按 project_path 计算标准相对路径；
    仅当 target_path 不在 project_path 下时，才按路径中的 appname 截取后缀。

    例如:
    project_path = "/Users/admin/workspace/my-app"
    target_path = "/Users/admin/workspace/my-app/src/main.java"
    返回: "src/main.java"

    特殊情况:
    target_path = "/other/path/my-app/src/test.java"
    project_path = "/workspace/my-app"
    返回: "src/test.java" (只要路径中包含 appname，就截取其后部分)
    """
    p_target = Path(target_path)
    p_project = Path(project_path)

    try:
        return p_target.relative_to(p_project)
    except ValueError:
        pass

    appname = p_project.name
    parts = p_target.parts
    if appname in parts:
        # 取最后一个同名目录，避免项目路径自身包含同名祖先目录时截错位置
        idx = len(parts) - 1 - parts[::-1].index(appname)
        return Path(*parts[idx + 1:])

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
