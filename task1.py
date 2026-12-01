#!/usr/bin/env python3
"""Audit the required files and image-lock.json of one CVE submission.

Usage: python3 task1.py /path/to/CVE-YYYY-NNNN
"""

import argparse
import json
import re
import sys
import tarfile
from pathlib import Path


PROFILE_ARCHIVE = "harbor-runtime-profile.tar.gz"
PROFILE_PREFIX = "harbor-runtime-profile"

# V2（历史解包交付）：profile 以目录形式提供，未发现 harbor-runtime-profile.tar.gz。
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


def nonempty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def member_name(info: tarfile.TarInfo) -> str:
    """Normalize one archive member to a prefix-relative path ('' for the root)."""
    name = info.name[2:] if info.name.startswith("./") else info.name
    return name.rstrip("/")


def audit_profile(archive_path: Path) -> list[bool]:
    results = []
    try:
        archive = tarfile.open(archive_path, mode="r:*")
    except (OSError, tarfile.TarError) as exc:
        results.append(report(False, PROFILE_ARCHIVE, f"无法读取归档：{exc}"))
        return results

    with archive:
        try:
            infos = archive.getmembers()
        except (OSError, tarfile.TarError) as exc:
            results.append(report(False, PROFILE_ARCHIVE, f"读取归档目录失败：{exc}"))
            return results

        members = [member_name(info) for info in infos]
        bad = [
            name
            for name in members
            if name
            and not (name == PROFILE_PREFIX or name.startswith(PROFILE_PREFIX + "/"))
        ]
        bad += [name for name in members if ".." in Path(name).parts or name.startswith("/")]
        results.append(
            report(
                not bad,
                f"{PROFILE_ARCHIVE} 成员前缀",
                "全部位于 harbor-runtime-profile/ 下" if not bad else f"存在不合规成员：{', '.join(sorted(set(bad))[:5])}",
            )
        )

        files = {name for name, info in zip(members, infos) if info.isfile()}
        by_name = {name: info for name, info in zip(members, infos)}
        for relative in V3_REQUIRED_MEMBERS:
            target = f"{PROFILE_PREFIX}/{relative}"
            ok = target in files
            results.append(report(ok, target, "存在" if ok else "归档内缺少该文件"))

        task_toml = f"{PROFILE_PREFIX}/task.toml"
        if task_toml in files:
            try:
                handle = archive.extractfile(by_name[task_toml])
                config_text = handle.read().decode("utf-8") if handle else ""
            except (OSError, tarfile.TarError, UnicodeError) as exc:
                results.append(report(False, "task.toml timeout_sec", f"读取失败：{exc}"))
            else:
                has_timeout = bool(TIMEOUT_KEY_PATTERN.search(config_text))
                results.append(
                    report(
                        not has_timeout,
                        "task.toml timeout_sec",
                        "发现配置项" if has_timeout else "未发现配置项",
                    )
                )

    return results


def audit_v2_layout(root: Path) -> list[bool]:
    """V2：profile 以解包目录形式交付。"""
    results = []
    for relative in V2_REQUIRED_DIRS:
        exists = (root / relative).is_dir()
        results.append(report(exists, relative + "/", "存在" if exists else "缺少目录"))
    for relative in V2_REQUIRED_FILES:
        exists = (root / relative).is_file()
        results.append(report(exists, relative, "存在" if exists else "缺少文件"))

    task_config = root / V2_TASK_CONFIG
    if task_config.is_file():
        try:
            config_text = task_config.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            results.append(report(False, "task.toml timeout_sec", f"读取失败：{exc}"))
        else:
            has_timeout = bool(TIMEOUT_KEY_PATTERN.search(config_text))
            results.append(
                report(
                    not has_timeout,
                    "task.toml timeout_sec",
                    "发现配置项" if has_timeout else "未发现配置项",
                )
            )
    return results


def audit_v3_layout(root: Path) -> list[bool]:
    """V3：profile 以 harbor-runtime-profile.tar.gz 交付，顶层内容受白名单约束。"""
    results = []
    for relative in V3_ALLOWED_DIRS:
        exists = (root / relative).is_dir()
        results.append(report(exists, relative + "/", "存在" if exists else "缺少目录"))
    for relative in V3_ALLOWED_FILES:
        if relative == PROFILE_ARCHIVE:
            continue  # 归档本身在 audit() 中单独报告
        exists = (root / relative).is_file()
        results.append(report(exists, relative, "存在" if exists else "缺少文件"))

    if (root / PROFILE_PREFIX).is_dir():
        results.append(
            report(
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
    results.append(
        report(
            not extras,
            "目录内容",
            "仅含 image-lock.json、images/、harbor-runtime-profile.tar.gz"
            if not extras
            else "存在多余内容：" + "、".join(extras) + f"（应移入 {PROFILE_PREFIX}/ 后一起打包为 {PROFILE_ARCHIVE}）",
        )
    )

    profile_archive = root / PROFILE_ARCHIVE
    if profile_archive.is_file():
        results.extend(audit_profile(profile_archive))
    return results


def audit(root: Path) -> bool:
    if not root.is_dir():
        report(False, str(root), "输入路径不是文件夹")
        return False

    print(f"审计目录：{root}")
    results = []
    has_archive = (root / PROFILE_ARCHIVE).is_file()
    if has_archive:
        print(f"交付版本：V3（发现 {PROFILE_ARCHIVE}，按打包格式检查）")
        results.extend(audit_v3_layout(root))
    else:
        print(f"交付版本：V2（未发现 {PROFILE_ARCHIVE}，按解包目录格式检查）")
        results.extend(audit_v2_layout(root))

    lock_path = root / "image-lock.json"
    if not lock_path.is_file():
        return False
    try:
        with lock_path.open(encoding="utf-8") as file:
            lock = json.load(file)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        report(False, "image-lock.json 格式", str(exc))
        return False

    if not isinstance(lock, dict):
        report(False, "image-lock.json 格式", "顶层必须是 JSON 对象")
        return False
    results.append(report(True, "image-lock.json 格式", "有效 JSON 对象"))

    task = lock.get("task")
    results.append(report(nonempty_string(task) and task.casefold() == root.name.casefold(), "task", f"应为 {root.name}（忽略大小写），实际为 {task!r}"))

    images = lock.get("images")
    valid_images = isinstance(images, list) and bool(images)
    results.append(report(valid_images, "images", "非空数组" if valid_images else "必须是非空数组"))
    if not valid_images:
        return all(results)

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

    return all(results)


def main() -> int:
    parser = argparse.ArgumentParser(description="审计单个 CVE 提交目录的必需文件和 image-lock.json")
    parser.add_argument("folder", type=Path, help="CVE-ID 文件夹路径")
    args = parser.parse_args()
    passed = audit(args.folder)
    print("审计结果：" + ("通过" if passed else "未通过"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())