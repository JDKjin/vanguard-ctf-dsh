#!/usr/bin/env python3
"""VANGUARD CTF 全套卸载器（安全保留你的 DSH 账号、模型配置与比赛题目目录）。

用法：
  python -X utf8 uninstall.py [--dsh-home PATH] [--profile desktop] [--purge-data] [--yes]

默认只移除插件与 Agent 预设本体；只有显式加上 --purge-data 才会一并删除
本插件在 DSH_HOME 下保存的加密托管库、算力节点与活动根目录指针。
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

PACKAGES = ("@local/dsh-guosai-preset", "@local/dsh-ctf")
PLUGIN_DATA_FILES = (
    "ctf-plugin.json",
    "vanguard-ctf-vault.enc.json",
    ".vanguard-ctf-vault.key",
    "vanguard-ctf-nodes.enc.json",
    "vanguard-ctf-compute.json",
)


def _unlink_safe(link_path: Path) -> None:
    if not link_path.exists() and not link_path.is_symlink():
        return
    if os.name == "nt":
        if link_path.is_dir():
            r = subprocess.run(["cmd", "/c", "rmdir", str(link_path)], capture_output=True)
            if r.returncode != 0 and link_path.exists():
                shutil.rmtree(link_path, ignore_errors=True)
        else:
            link_path.unlink(missing_ok=True)
    else:
        if link_path.is_symlink() or link_path.is_file():
            link_path.unlink(missing_ok=True)
        else:
            shutil.rmtree(link_path, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="卸载 VANGUARD CTF 全套（默认不删账号托管数据）")
    ap.add_argument("--dsh-home", help="DSH_HOME 路径（默认读取环境变量或 ~/.dsh）")
    ap.add_argument("--profile", default="desktop", help="DSH profile 名称（默认 desktop）")
    ap.add_argument("--purge-data", action="store_true", help="同时删除插件加密托管库、算力节点与活动目录指针")
    ap.add_argument("--yes", "-y", action="store_true", help="非交互确认")
    args = ap.parse_args(argv)

    env_home = os.environ.get("DSH_HOME", "").strip()
    dsh_home = Path(args.dsh_home or env_home or (Path.home() / ".dsh")).expanduser().resolve()
    prof_dir = dsh_home / "profiles" / args.profile

    if not args.yes and sys.stdin.isatty():
        extra = "（并清空插件加密托管库/算力节点数据）" if args.purge_data else "（保留加密托管库/算力节点数据）"
        ans = input(f"确认从 {dsh_home} (profile={args.profile}) 卸载 VANGUARD CTF 全套？{extra} [y/N]: ").strip().lower()
        if ans not in ("y", "yes"):
            print("已取消。")
            return 0

    pkg_path = prof_dir / "package.json"
    if pkg_path.is_file():
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        backup = prof_dir / f"package.json.bak-uninstall-{stamp}"
        shutil.copy2(pkg_path, backup)
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        deps = pkg.get("dependencies") or {}
        for name in PACKAGES:
            deps.pop(name, None)
        dsh_sec = pkg.get("dsh") or {}
        prof_sec = dsh_sec.get("profile") or {}
        if isinstance(prof_sec.get("bundles"), list):
            prof_sec["bundles"] = [b for b in prof_sec["bundles"] if b not in PACKAGES]
        pkg_path.write_text(json.dumps(pkg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"[OK] 已从 {pkg_path} 移除注册（备份：{backup.name}）")

    nm_local = prof_dir / "node_modules" / "@local"
    for short_name in ("dsh-guosai-preset", "dsh-ctf"):
        lp = nm_local / short_name
        if lp.exists() or lp.is_symlink():
            _unlink_safe(lp)
            print(f"[OK] 已移除链接：{lp}")

    for target in (
        dsh_home / "local-bundles" / "dsh-guosai-preset",
        dsh_home / "local-bundles" / "dsh-ctf",
        dsh_home / "skills" / "guosai-2026",
    ):
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
            print(f"[OK] 已删除目录：{target}")

    if args.purge_data:
        for fn in PLUGIN_DATA_FILES:
            fp = dsh_home / fn
            if fp.exists():
                fp.unlink()
                print(f"[OK] 已清理插件数据：{fp}")

    print("卸载完成。请完全重启 DSH Desktop。你的 DSH 模型配置与比赛题目目录未被改动。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
