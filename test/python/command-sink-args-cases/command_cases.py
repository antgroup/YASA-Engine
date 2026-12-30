import asyncio
import os
import subprocess


def popen_with_tainted_env_option():
    env_value = os.getenv("MY_VAR", "v")
    return subprocess.Popen(["git", "status"], env={"MY_VAR": env_value})


def popen_with_tainted_cwd_option():
    cwd_value = os.getenv("WORK_DIR", "/tmp")
    return subprocess.Popen(["git", "status"], cwd=cwd_value)


def popen_with_tainted_command_positional():
    command = os.getenv("CMD", "git status")
    return subprocess.Popen(command, shell=True)


def popen_with_tainted_command_keyword():
    command = os.getenv("CMD", "git status")
    return subprocess.Popen(args=command, shell=True)


def popen_with_tainted_command_keyword_reordered():
    command = os.getenv("CMD", "git status")
    return subprocess.Popen(shell=True, args=command)


async def asyncio_shell_with_tainted_command_positional():
    command = os.getenv("CMD", "echo hi")
    return await asyncio.create_subprocess_shell(command)


async def asyncio_shell_with_tainted_command_keyword():
    command = os.getenv("CMD", "echo hi")
    return await asyncio.create_subprocess_shell(cmd=command)


async def asyncio_shell_with_tainted_env_option():
    env_value = os.getenv("MY_VAR", "v")
    return await asyncio.create_subprocess_shell("git status", env={"MY_VAR": env_value})
