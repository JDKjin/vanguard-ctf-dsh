#!/usr/bin/env python3
"""VANGUARD CTF All-in-One 一键安装器（Windows / macOS / Linux，零第三方依赖）。

将以下两件套安装并注册到本机 DeepSeek Harness (DSH)：
  1. @local/dsh-guosai-preset  —— CTF 解题 Agent 本体（guosai2026 预设 + 19 份技能/参考 + 9 工具 + 28 工具 MCP）
  2. @local/dsh-ctf            —— CTF 自动化竞赛工作台插件（1.10.0-vanguard + Rust 原生内核）

用法示例：
  python -X utf8 install.py
  python -X utf8 install.py --dsh-home "D:\\dsh" --profile desktop --set-default --yes
  python -X utf8 install.py --install-deps --yes
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRESET_SRC = HERE / "dsh-guosai-preset"
SKILL_SRC = PRESET_SRC / "skills" / "guosai-2026"
PLUGIN_SRC = HERE / "dsh-ctf"

EXCLUDED_DIRS = {"__pycache__", "node_modules", "target", ".ctf", ".git"}
EXCLUDED_SUFFIXES = {".pyc", ".pdb", ".key", ".log", ".sqlite", ".db"}
EXCLUDED_NAMES = {"state.json", "ctf-plugin.json"}


def _is_excluded(path: Path) -> bool:
    if any(part in EXCLUDED_DIRS for part in path.parts):
        return True
    name_low = path.name.lower()
    if path.suffix.lower() in EXCLUDED_SUFFIXES or name_low in EXCLUDED_NAMES:
        return True
    if name_low.endswith(".enc.json"):
        return True
    return False


def _timestamp() -> str:
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")


def _mirror_clean(src: Path, dst: Path) -> int:
    if not src.is_dir():
        raise SystemExit(f"[错误] 缺少安装包目录：{src}")
    dst.mkdir(parents=True, exist_ok=True)
    copied = 0
    keep: set[str] = set()
    for p in sorted(src.rglob("*")):
        if not p.is_file() or _is_excluded(p.relative_to(src)):
            continue
        rel = p.relative_to(src)
        keep.add(rel.as_posix())
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, target)
        copied += 1

    # Remove stale files inside destination (never delete outside dst)
    for p in sorted(dst.rglob("*"), reverse=True):
        if p.is_file():
            rel = p.relative_to(dst)
            if _is_excluded(rel) or rel.as_posix() not in keep:
                try:
                    p.unlink()
                except OSError:
                    pass
        elif p.is_dir():
            try:
                if not any(p.iterdir()):
                    p.rmdir()
            except OSError:
                pass
    return copied


def _unlink_safe(link_path: Path) -> None:
    """Safely remove an existing symlink/junction/directory without recursing into link targets."""
    if not link_path.exists() and not link_path.is_symlink():
        return
    if os.name == "nt":
        if link_path.is_dir():
            # `rmdir` on a Windows junction removes ONLY the junction, never the target files.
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


def _link_or_copy(src: Path, dst: Path) -> str:
    dst.parent.mkdir(parents=True, exist_ok=True)
    _unlink_safe(dst)
    if os.name == "nt":
        r = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(dst), str(src)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        if r.returncode == 0:
            return "junction"
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pdb"))
        return "copy"
    try:
        os.symlink(str(src), str(dst), target_is_directory=True)
        return "symlink"
    except OSError:
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pdb"))
        return "copy"


def _detect_dsh_home(explicit: str | None, assume_yes: bool) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    env_home = os.environ.get("DSH_HOME", "").strip()
    default = Path(env_home).expanduser().resolve() if env_home else (Path.home() / ".dsh").resolve()
    if assume_yes or not sys.stdin.isatty():
        return default
    print(f"检测到 DSH_HOME 默认目录：{default}")
    ans = input("直接回车确认，或输入你的自定义 DSH_HOME 路径：").strip()
    if ans:
        return Path(ans.strip('"').strip("'")).expanduser().resolve()
    return default


def _register_profile(
    dsh_home: Path,
    profile: str,
    bundle_dst: Path,
    plugin_dst: Path,
) -> dict:
    prof_dir = dsh_home / "profiles" / profile
    prof_dir.mkdir(parents=True, exist_ok=True)
    pkg_path = prof_dir / "package.json"
    backup_path = None

    if pkg_path.is_file():
        backup_path = prof_dir / f"package.json.bak-{_timestamp()}"
        shutil.copy2(pkg_path, backup_path)
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    else:
        pkg = {
            "name": f"dsh-profile-{profile}",
            "private": True,
            "dependencies": {},
            "dsh": {
                "profile": {
                    "bundles": [
                        "@deepseek-ai/dsh-base",
                        "@deepseek-ai/dsh-web-app",
                        "@deepseek-ai/dsh-desktop-host",
                    ]
                }
            },
        }

    deps = pkg.setdefault("dependencies", {})
    deps["@local/dsh-guosai-preset"] = f"link:{bundle_dst.as_posix()}"
    deps["@local/dsh-ctf"] = f"link:{plugin_dst.as_posix()}"

    dsh_sec = pkg.setdefault("dsh", {})
    prof_sec = dsh_sec.setdefault("profile", {})
    bundles = list(prof_sec.get("bundles") or [])
    for name in ("@local/dsh-guosai-preset", "@local/dsh-ctf"):
        if name not in bundles:
            bundles.append(name)
    prof_sec["bundles"] = bundles

    pkg_path.write_text(json.dumps(pkg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    nm_local = prof_dir / "node_modules" / "@local"
    mode_preset = _link_or_copy(bundle_dst, nm_local / "dsh-guosai-preset")
    mode_plugin = _link_or_copy(plugin_dst, nm_local / "dsh-ctf")

    return {
        "profile_dir": str(prof_dir),
        "package_json": str(pkg_path),
        "backup": str(backup_path) if backup_path else None,
        "link_modes": {"dsh-guosai-preset": mode_preset, "dsh-ctf": mode_plugin},
    }


def _set_default_preset(dsh_home: Path, profile: str) -> str:
    patch_path = dsh_home / "profiles" / profile / "cordis.patch.yml"
    if patch_path.is_file():
        txt = patch_path.read_text(encoding="utf-8")
        backup = dsh_home / "profiles" / profile / f"cordis.patch.yml.bak-{_timestamp()}"
        shutil.copy2(patch_path, backup)
        if "id: agent-preset-registry" in txt:
            if re.search(r"selectedDefault:\s*[^\r\n]+", txt):
                new_txt = re.sub(
                    r"(selectedDefault:\s*)[^\r\n]+",
                    r"\1guosai2026",
                    txt,
                    count=1,
                )
            else:
                new_txt = re.sub(
                    r"(id:\s*agent-preset-registry\s*\r?\n\s*name:\s*'@deepseek-ai/dsh-agent-preset-registry'\s*\r?\n\s*config:\s*\r?\n)",
                    r"\1    selectedDefault: guosai2026\n",
                    txt,
                    count=1,
                )
            patch_path.write_text(new_txt, encoding="utf-8", newline="\n")
            return f"已更新 {patch_path}（备份：{backup.name}）"
        snippet = (
            "\n- id: agent-preset-registry\n"
            "  name: '@deepseek-ai/dsh-agent-preset-registry'\n"
            "  config:\n"
            "    default: standard\n"
            "    selectedDefault: guosai2026\n"
        )
        patch_path.write_text(txt.rstrip() + "\n" + snippet, encoding="utf-8", newline="\n")
        return f"已追加默认预设到 {patch_path}（备份：{backup.name}）"

    patch_path.parent.mkdir(parents=True, exist_ok=True)
    content = (
        "- id: agent-preset-registry\n"
        "  name: '@deepseek-ai/dsh-agent-preset-registry'\n"
        "  config:\n"
        "    default: standard\n"
        "    selectedDefault: guosai2026\n"
    )
    patch_path.write_text(content, encoding="utf-8", newline="\n")
    return f"已创建 {patch_path}"


def _probe_mcp(python_exe: Path, mcp_script: Path) -> tuple[bool, str]:
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "install-check", "version": "1.0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]
    payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
    try:
        r = subprocess.run(
            [str(python_exe), "-I", str(mcp_script)],
            input=payload,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=15,
        )
        if r.returncode != 0:
            return False, f"退出码 {r.returncode}: {r.stderr.strip()[:160]}"
        tools_count = 0
        for line in r.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("id") == 2:
                tools_count = len((msg.get("result") or {}).get("tools") or [])
        return tools_count > 0, f"{tools_count} 个 eager MCP 工具就绪"
    except Exception as exc:
        return False, str(exc)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="安装 VANGUARD CTF 全套（guosai2026 Agent + @local/dsh-ctf 插件）")
    ap.add_argument("--dsh-home", help="DSH_HOME 路径（默认读取环境变量或 ~/.dsh）")
    ap.add_argument("--profile", default="desktop", help="DSH profile 名称（默认 desktop）")
    ap.add_argument("--python", dest="python_exe", help="绑定给 MCP 与工具箱的 Python 3 路径（默认当前 Python）")
    ap.add_argument("--set-default", action="store_true", help="将 guosai2026 设为默认 Agent 预设")
    ap.add_argument("--install-deps", action="store_true", help="安装 requirements.txt 中的可选 Python 增强依赖")
    ap.add_argument("--yes", "-y", action="store_true", help="非交互模式（自动确认检测路径）")
    args = ap.parse_args(argv)

    if sys.version_info < (3, 10):
        print(f"[错误] 需要 Python 3.10+，当前版本：{sys.version}", file=sys.stderr)
        return 1

    python_exe = Path(args.python_exe).expanduser().resolve() if args.python_exe else Path(sys.executable).resolve()
    if not python_exe.is_file():
        print(f"[错误] Python 可执行文件不存在：{python_exe}", file=sys.stderr)
        return 1

    dsh_home = _detect_dsh_home(args.dsh_home, args.yes)
    bundle_dst = dsh_home / "local-bundles" / "dsh-guosai-preset"
    skill_dst = dsh_home / "skills" / "guosai-2026"
    plugin_dst = dsh_home / "local-bundles" / "dsh-ctf"

    print("=" * 64)
    print(" VANGUARD CTF 全套安装器（v2026.29.0 / 插件 1.10.0-vanguard）")
    print("=" * 64)
    print(f" DSH_HOME : {dsh_home}")
    print(f" Profile  : {args.profile}")
    print(f" Python   : {python_exe}")
    print("-" * 64)

    n_bundle = _mirror_clean(PRESET_SRC, bundle_dst)
    n_skill = _mirror_clean(SKILL_SRC, skill_dst)
    n_plugin = _mirror_clean(PLUGIN_SRC, plugin_dst)
    print(f"[1/5] 已同步文件：Agent 本体 {n_bundle} 个，技能 {n_skill} 个，工作台插件 {n_plugin} 个")

    r_build = subprocess.run(
        [
            str(python_exe), "-X", "utf8", str(bundle_dst / "build.py"),
            "--dsh-home", str(dsh_home),
            "--bundle-dir", str(bundle_dst),
            "--python", str(python_exe),
        ],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if r_build.returncode != 0:
        print(f"[错误] 生成本机 cordis.patch.yml 失败：\n{r_build.stderr}\n{r_build.stdout}", file=sys.stderr)
        return 1
    print(f"[2/5] 已按本机路径渲染 cordis.patch.yml 与 persona.md")

    reg = _register_profile(dsh_home, args.profile, bundle_dst, plugin_dst)
    print(f"[3/5] 已注册至 profile「{args.profile}」（{reg['link_modes']}）")
    if reg["backup"]:
        print(f"      已备份原 package.json -> {Path(reg['backup']).name}")

    if args.set_default:
        msg = _set_default_preset(dsh_home, args.profile)
        print(f"      默认预设：{msg}")

    if args.install_deps:
        req = HERE / "requirements.txt"
        if req.is_file():
            print("[4/5] 正在安装可选 Python 依赖（离线或失败不影响核心启动）…")
            rp = subprocess.run([str(python_exe), "-m", "pip", "install", "-r", str(req)])
            if rp.returncode != 0:
                print("[提示] 部分可选依赖安装失败，核心 stdlib 工具箱与 MCP 仍可正常工作。")
    else:
        print("[4/5] 跳过可选 Python 依赖安装（如需 Word 导出 / SSH 远端 / 格密码库，可加 --install-deps）")

    print("[5/5] 正在执行安装后自检…")
    patch_txt = (bundle_dst / "cordis.patch.yml").read_text(encoding="utf-8")
    assert "{{" not in patch_txt and "}}" not in patch_txt, "cordis.patch.yml 仍含未渲染占位符"
    assert "modelSelection: false" in patch_txt and "modelDiscovery: false" in patch_txt, "单模型锁定配置缺失"
    print("  [OK] cordis.patch.yml 渲染完整，单模型锁定已启用")

    r_doc = subprocess.run(
        [str(python_exe), "-I", str(bundle_dst / "tools" / "ctfkit.py"), "doctor"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=30,
    )
    if r_doc.returncode == 0:
        try:
            doc = json.loads(r_doc.stdout)
            print(f"  [OK] ctfkit.py doctor 正常（Python {doc.get('python', '').split()[0]}，WSL={'就绪' if doc.get('wsl_ok') else '未检测'}）")
        except Exception:
            print("  [OK] ctfkit.py doctor 已返回")
    else:
        print(f"  [提示] ctfkit.py doctor 返回 {r_doc.returncode}：{r_doc.stderr.strip()[:120]}")

    mcp_ok, mcp_msg = _probe_mcp(python_exe, bundle_dst / "tools" / "vanguard_mcp.py")
    print(f"  [{'OK' if mcp_ok else '提示'}] vanguard_mcp.py：{mcp_msg}")

    native_exe = plugin_dst / "bin" / "dsh-ctf-core.exe"
    if os.name == "nt" and native_exe.is_file():
        rn = subprocess.run([str(native_exe), "version"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if rn.returncode == 0:
            print(f"  [OK] Rust 原生加速核心：{rn.stdout.strip()}")
        else:
            print("  [提示] Rust 原生核心无法运行，将自动回落 JS 模式")
    else:
        print("  [提示] 非 Windows 环境或未编译原生核心：插件将自动以轻量 JS 模式运行")
        print(f"         （可选编译：rustc --edition 2021 -C opt-level=z -C strip=symbols {plugin_dst / 'native' / 'dsh_ctf_core.rs'} -o {plugin_dst / 'bin' / 'dsh-ctf-core'}）")

    print("=" * 64)
    print(" 安装完成！下一步操作：")
    print("  1. 完全退出并重启 DSH Desktop（包括系统托盘图标）")
    print("  2. 在 DSH「设置 → 模型」中配置你自己的模型供应商与 API Key")
    print("  3. 新建会话选择预设「VANGUARD·国赛 2026（DSH 原生）」")
    print("  4. 点击左下角「⚑ CTF 模式」初始化空白比赛根目录，开始使用")
    print(" 详细说明请查看同目录下的《使用与安装手册.md》")
    print("=" * 64)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
