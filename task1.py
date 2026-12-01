#!/usr/bin/env python3
"""Audit the required files and image-lock.json of one CVE submission.

Usage: python3 task1.py /path/to/CVE-YYYY-NNNN

顶层存在 harbor-runtime-profile.tar.gz 时按 V3（打包交付）检查；
未发现该归档时按 V2（解包目录交付）检查。若 V3 的打包布局不合规，
但目录本身满足 V2 解包布局，则按 V2 判定通过。
"""

import argparse
import json
import re
import sys
import tarfile
from pathlib import Path


PROFILE_ARCHIVE = "harbor-runtime-profile.tar.gz"
PROFILE_PREFIX = "harbor-runtime-profile"

# V2（历史解包交付）：profile 以目录形式提供。
V2_REQUIRED_DIRS = (
    PROFILE_PREFIX,
    f"{PROFILE_PREFIX}/environment",
    f"{PROFILE_PREFIX}/tests",
)
V2_REQUIRED_FILES = (
    "image-lock.json",
    f"{PROFILE_PREFIX}/task.toml",
    f"{PROFILE_PREFIX}/instruction.md",
    f"{PROFILE_PREFIX}/environment/docker-compose.yaml",
    f"{PROFILE_PREFIX}/tests/test.sh",
)
V2_TASK_CONFIG = f"{PROFILE_PREFIX}/task.toml"

# V3（打包交付）：存在 harbor-runtime-profile.tar.gz，顶层只允许三项。
V3_ALLOWED_DIRS = ("images",)
V3_ALLOWED_FILES = ("image-lock.json", PROFILE_ARCHIVE)
V3_REQUIRED_MEMBERS = (
    "task.toml",
    "instruction.md",
    "environment/docker-compose.yaml",
    "tests/test.sh",
)

TIMEOUT_KEY_PATTERN = re.compile(r"^\s*(?:timeout_sec|\"timeout_sec\"|'timeout_sec')\s*=", re.MULTILINE)


def report(ok: bool, label: str, detail: str = "") -> bool:
    print(f"{'✓' if ok else '✗'} {label}{': ' + detail if detail else ''}")
    return ok


def emit(checks: list[tuple[bool, str, str]]) -> list[bool]:
    return [report(ok, label, detail) for ok, label, detail in checks]


def nonempty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def member_name(info: tarfile.TarInfo) -> str:
    """Normalize one archive member to a prefix-relative path ('' for the root)."""
    name = info.name[2:] if info.name.startswith("./") else info.name
    return name.rstrip("/")


def audit_profile(archive_path: Path) -> list[tuple[bool, str, str]]:
    checks: list[tuple[bool, str, str]] = []
    try:
        archive = tarfile.open(archive_path, mode="r:*")
    except (OSError, tarfile.TarError) as exc:
        checks.append((False, PROFILE_ARCHIVE, f"无法读取归档：{exc}"))
        return checks

    with archive:
        try:
            infos = archive.getmembers()
        except (OSError, tarfile.TarError) as exc:
            checks.append((False, PROFILE_ARCHIVE, f"读取归档目录失败：{exc}"))
            return checks

        members = [member_name(info) for info in infos]
        bad = [
            name
            for name in members
            if name
            and not (name == PROFILE_PREFIX or name.startswith(PROFILE_PREFIX + "/"))
        ]
        bad += [name for name in members if ".." in Path(name).parts or name.startswith("/")]
        checks.append(
            (
                not bad,
                f"{PROFILE_ARCHIVE} 成员前缀",
                "全部位于 harbor-runtime-profile/ 下" if not bad else f"存在不合规成员：{', '.join(sorted(set(bad))[:5])}",
            )
        )

        by_name = {name: info for name, info in zip(members, infos)}
        files = {name for name, info in by_name.items() if info.isfile()}
        for relative in V3_REQUIRED_MEMBERS:
            target = f"{PROFILE_PREFIX}/{relative}"
            checks.append((target in files, target, "存在" if target in files else "归档内缺少该文件"))

        task_toml = f"{PROFILE_PREFIX}/task.toml"
        if task_toml in files:
            try:
                handle = archive.extractfile(by_name[task_toml])
                config_text = handle.read().decode("utf-8") if handle else ""
            except (OSError, tarfile.TarError, UnicodeError) as exc:
                checks.append((False, "task.toml timeout_sec", f"读取失败：{exc}"))
            else:
                has_timeout = bool(TIMEOUT_KEY_PATTERN.search(config_text))
                checks.append(
                    (not has_timeout, "task.toml timeout_sec", "发现配置项" if has_timeout else "未发现配置项")
                )

    return checks


def audit_v2_layout(root: Path) -> list[tuple[bool, str, str]]:
    """V2：profile 以解包目录形式交付。"""
    checks: list[tuple[bool, str, str]] = []
    for relative in V2_REQUIRED_DIRS:
        exists = (root / relative).is_dir()
        checks.append((exists, relative + "/", "存在" if exists else "缺少目录"))
    for relative in V2_REQUIRED_FILES:
        exists = (root / relative).is_file()
        checks.append((exists, relative, "存在" if exists else "缺少文件"))

    task_config = root / V2_TASK_CONFIG
    if task_config.is_file():
        try:
            config_text = task_config.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            checks.append((False, "task.toml timeout_sec", f"读取失败：{exc}"))
        else:
            has_timeout = bool(TIMEOUT_KEY_PATTERN.search(config_text))
            checks.append(
                (not has_timeout, "task.toml timeout_sec", "发现配置项" if has_timeout else "未发现配置项")
            )
    return checks


def audit_v3_layout(root: Path) -> list[tuple[bool, str, str]]:
    """V3：profile 以 harbor-runtime-profile.tar.gz 交付，顶层内容受白名单约束。"""
    checks: list[tuple[bool, str, str]] = []
    for relative in V3_ALLOWED_DIRS:
        exists = (root / relative).is_dir()
        checks.append((exists, relative + "/", "存在" if exists else "缺少目录"))
    for relative in V3_ALLOWED_FILES:
        if relative == PROFILE_ARCHIVE:
            continue  # 归档本身由 audit_profile 报告
        exists = (root / relative).is_file()
        checks.append((exists, relative, "存在" if exists else "缺少文件"))

    if (root / PROFILE_PREFIX).is_dir():
        checks.append(
            (
                False,
                PROFILE_PREFIX + "/",
                f"不允许直接散放解包目录，请将其下内容打包为 {PROFILE_ARCHIVE} 后删除该目录",
            )
        )

    extras = sorted(
        entry.name
        for entry in root.iterdir()
        if entry.name not in V3_ALLOWED_FILES and entry.name not in V3_ALLOWED_DIRS
    )
    checks.append(
        (
            not extras,
            "目录内容",
            "仅含 image-lock.json、images/、harbor-runtime-profile.tar.gz"
            if not extras
            else "存在多余内容：" + "、".join(extras) + f"（应移入 {PROFILE_PREFIX}/ 后一起打包为 {PROFILE_ARCHIVE}）",
        )
    )

    profile_archive = root / PROFILE_ARCHIVE
    if profile_archive.is_file():
        checks.extend(audit_profile(profile_archive))
    return checks


def audit(root: Path) -> tuple[str, bool]:
    if not root.is_dir():
        report(False, str(root), "输入路径不是文件夹")
        return "无", False

    print(f"审计目录：{root}")

    # V2：解包目录布局
    print(f"\n== V2 审计（{PROFILE_PREFIX}/ 解包目录）==")
    v2_checks = audit_v2_layout(root)
    v2_passed = all(emit(v2_checks))
    print(f"V2 审计结果：{'通过' if v2_passed else '未通过'}")

    # V3：打包布局（不存在时记录为不存在）
    v3_exists = (root / PROFILE_ARCHIVE).is_file()
    print(f"\n== V3 审计（{PROFILE_ARCHIVE} 打包）==")
    if v3_exists:
        v3_checks = audit_v3_layout(root)
        v3_passed = all(emit(v3_checks))
        print(f"V3 审计结果：{'通过' if v3_passed else '未通过'}")
    else:
        v3_passed = False
        print(f"✗ {PROFILE_ARCHIVE}: 不存在")
        print("V3 审计结果：不存在")

    results: list[bool] = [v2_passed or v3_passed]

    lock_path = root / "image-lock.json"
    if not lock_path.is_file():
        return "无", False
    try:
        with lock_path.open(encoding="utf-8") as file:
            lock = json.load(file)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        report(False, "image-lock.json 格式", str(exc))
        return "无", False

    if not isinstance(lock, dict):
        report(False, "image-lock.json 格式", "顶层必须是 JSON 对象")
        return "无", False
    print("\n== image-lock.json 审计 ==")
    results.append(report(True, "image-lock.json 格式", "有效 JSON 对象"))

    task = lock.get("task")
    results.append(report(nonempty_string(task) and task.casefold() == root.name.casefold(), "task", f"应为 {root.name}（忽略大小写），实际为 {task!r}"))

    images = lock.get("images")
    valid_images = isinstance(images, list) and bool(images)
    results.append(report(valid_images, "images", "非空数组" if valid_images else "必须是非空数组"))
    if not valid_images:
        return ("V3" if v3_passed else "V2" if v2_passed else "无"), all(results)

    roles = set()
    for index, entry in enumerate(images):
        prefix = f"images[{index}]"
        if not isinstance(entry, dict):
            results.append(report(False, prefix, "必须是对象"))
            continue
        for key in ("role", "ref", "archive"):
            value = entry.get(key)
            results.append(report(nonempty_string(value), f"{prefix}.{key}", "有效" if nonempty_string(value) else "缺少或不是非空字符串"))
        if nonempty_string(entry.get("role")):
            roles.add(entry["role"])

    if len(images) == 1:
        # 单镜像任务（如浏览器靶场）由这一个镜像充当目标环境，不强制区分 agent/target。
        role = images[0].get("role") if isinstance(images[0], dict) else None
        results.append(report(nonempty_string(role), "images role", f"单镜像任务，role={role}"))
    else:
        for role in ("agent", "target"):
            results.append(report(role in roles, f"images role={role}", "存在" if role in roles else "缺少"))

    if v3_passed:
        version = "V3"
    elif v2_passed:
        version = "V2"
    else:
        version = "无"
    return version, all(results)


def main() -> int:
    parser = argparse.ArgumentParser(description="审计单个 CVE 提交目录的必需文件和 image-lock.json")
    parser.add_argument("folder", type=Path, help="CVE-ID 文件夹路径")
    args = parser.parse_args()
    version, passed = audit(args.folder)
    print("\n审计结果：" + ("通过" if passed else "未通过"))
    print("交付版本：" + version)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())