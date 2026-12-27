#!/usr/bin/env python3
"""Standalone CI & local audit suite for the VANGUARD CTF open-source repo.

Checks:
  1. Zero forbidden files (.enc.json, .key, .pdb, state.json, __pycache__, .sqlite, .db)
  2. Zero personal paths, private LAN IPs, API keys, JWTs, or banned single-model tokens
  3. All relative Markdown links and image paths in README*.md & docs/*.md resolve
  4. dsh-guosai-preset/build.py --check passes and persona.md < 4200 chars
  5. dsh-ctf/package.json engines.dsh accepts 0.4.0-rc.1 and 0.3.0-rc.2
  6. Zero window.confirm( in dsh-ctf/client.js
  7. Every .py compiles, every .js/.mjs passes node --check, every .json parses
  8. vanguard_mcp.py returns exactly 28 tools over JSON-RPC initialize + tools/list
"""
from __future__ import annotations

import json
import py_compile
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

SKIP_DIRS = {".git", "node_modules", "__pycache__", "target"}
FORBIDDEN_DIR_NAMES = {".ctf", "__pycache__", "target"}
FORBIDDEN_SUFFIXES = {".pdb", ".key", ".sqlite", ".db", ".log"}
FORBIDDEN_NAMES = {"state.json", "ctf-plugin.json", ".credentials.yaml"}

TEXT_EXTS = {
    ".py", ".js", ".mjs", ".json", ".yml", ".yaml", ".md",
    ".rs", ".ps1", ".bat", ".txt", ".svg",
}

FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Users_DELL", re.compile(r"Users[\\/]+DELL", re.I)),
    ("E_traexiangmu", re.compile(r"E:[\\/]+traexiangmu", re.I)),
    ("E_dsh", re.compile(r"E:[\\/]+dsh", re.I)),
    ("D_CTF_AGENT", re.compile(r"D:[\\/]+CTF-AGENT", re.I)),
    ("D_mitan", re.compile(r"D:[\\/]+密探", re.I)),
    ("D_artex", re.compile(r"D:[\\/]+artex", re.I)),
    ("D_QQ", re.compile(r"D:[\\/]+QQ", re.I)),
    ("E_tianhu", re.compile(r"E:[\\/]+tianhu", re.I)),
    ("E_MISC", re.compile(r"E:[\\/]+MISC", re.I)),
    ("E_IDA", re.compile(r"E:[\\/]+IDA\s+Professional", re.I)),
    ("E_jadx", re.compile(r"E:[\\/]+jadx-gui", re.I)),
    ("E_deepseek_harness", re.compile(r"E:[\\/]+deepseek-harness", re.I)),
    ("E_firefox_dl", re.compile(r"E:[\\/]+1火狐下载", re.I)),
    ("lan_ip_192_168", re.compile(r"192\.168\.\d+\.\d+")),
    ("lan_ip_10_10_70", re.compile(r"10\.10\.70\.\d+")),
    ("api_key_like", re.compile(r"sk-[A-Za-z0-9]{16,}")),
    ("jwt_like", re.compile(r"eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}")),
]

BANNED_SINGLE_MODEL_TOKENS = (
    "list_subagent_models",
    "escalate_model_via_list_subagent_models",
    "升模",
)


def main() -> int:
    errors: list[str] = []
    checks_passed = 0

    def record(ok: bool, label: str, detail: str = "") -> None:
        nonlocal checks_passed
        if ok:
            checks_passed += 1
        else:
            errors.append(f"{label}: {detail}")

    # 1 & 2 & 7: Walk repo files
    py_count = 0
    js_count = 0
    json_count = 0
    for p in sorted(REPO.rglob("*")):
        rel = p.relative_to(REPO)
        if any(part == ".git" for part in rel.parts):
            continue
        if any(part in FORBIDDEN_DIR_NAMES for part in rel.parts):
            # Ignore __pycache__ if created outside repo? No, fail if present inside repo.
            if p.is_file() or p.name in FORBIDDEN_DIR_NAMES:
                record(False, "forbidden_dir", rel.as_posix())
            continue
        if not p.is_file():
            continue

        low_name = p.name.lower()
        if (
            p.suffix.lower() in FORBIDDEN_SUFFIXES
            or low_name in FORBIDDEN_NAMES
            or low_name.endswith(".enc.json")
        ):
            record(False, "forbidden_file", rel.as_posix())
            continue

        if rel.as_posix() != "tests/smoke_oss.py" and p.suffix.lower() in TEXT_EXTS:
            txt = p.read_text(encoding="utf-8", errors="ignore")
            for pname, pat in FORBIDDEN_PATTERNS:
                ms = pat.findall(txt)
                if ms:
                    record(False, f"privacy:{pname}", f"{rel.as_posix()} -> {ms[0][:60]}")
            if rel.as_posix().startswith("dsh-guosai-preset/"):
                for tok in BANNED_SINGLE_MODEL_TOKENS:
                    if tok in txt:
                        record(False, "single_model_lock", f"{rel.as_posix()} contains {tok}")

        if p.suffix.lower() == ".py":
            try:
                py_compile.compile(str(p), doraise=True)
                py_count += 1
            except Exception as exc:
                record(False, "py_compile", f"{rel.as_posix()}: {exc}")
        elif p.suffix.lower() in {".js", ".mjs"} and shutil.which("node"):
            rc = subprocess.run(["node", "--check", str(p)], capture_output=True, text=True)
            if rc.returncode == 0:
                js_count += 1
            else:
                record(False, "node_check", f"{rel.as_posix()}: {rc.stderr.strip()[:200]}")
        elif p.suffix.lower() == ".json":
            try:
                json.loads(p.read_text(encoding="utf-8"))
                json_count += 1
            except Exception as exc:
                record(False, "json_parse", f"{rel.as_posix()}: {exc}")

    # Clean up __pycache__ generated by py_compile
    for pc in sorted(REPO.rglob("__pycache__"), reverse=True):
        if pc.is_dir():
            shutil.rmtree(pc, ignore_errors=True)

    record(py_count > 0, "py_files_compiled", f"count={py_count}")
    record(js_count > 0, "js_files_checked", f"count={js_count}")
    record(json_count > 0, "json_files_parsed", f"count={json_count}")

    # 3: Verify relative Markdown image/doc links
    md_files = [REPO / "README.md", REPO / "README.en.md"]
    docs_dir = REPO / "docs"
    if docs_dir.is_dir():
        md_files += sorted(docs_dir.glob("*.md"))
    link_count = 0
    for md in md_files:
        if not md.is_file():
            record(False, "md_missing", md.name)
            continue
        txt = md.read_text(encoding="utf-8")
        # Strip fenced code blocks before checking links
        no_code = re.sub(r"```[\s\S]*?```", "", txt)
        for m in re.finditer(r"!?\[[^\]]*\]\(([^)]+)\)", no_code):
            target = m.group(1).strip().split("#", 1)[0].split(" ", 1)[0]
            if not target or re.match(r"^(?:https?:|mailto:|file:)", target, re.I):
                continue
            resolved = (md.parent / target).resolve()
            link_count += 1
            if not resolved.exists():
                record(False, "broken_link", f"{md.relative_to(REPO).as_posix()} -> {target}")
    record(link_count >= 12, "md_links_verified", f"count={link_count}")

    # 3b: Explicitly verify all 6 showcase screenshots exist
    expected_imgs = [
        "ciscn2026-scoreboard-34of45.jpg",
        "api-usage-9.48b-tokens.png",
        "workbench-live-ui.jpg",
        "model-control-center.png",
        "compute-linkage-center.png",
        "credential-vault-aes256.png",
    ]
    for img in expected_imgs:
        ip = REPO / "docs" / "images" / img
        record(ip.is_file() and ip.stat().st_size > 1000, f"image:{img}", str(ip))

    # 4: Preset build.py --check & persona budget
    build_py = REPO / "dsh-guosai-preset" / "build.py"
    rb = subprocess.run([sys.executable, "-X", "utf8", str(build_py), "--check"], capture_output=True, text=True, encoding="utf-8")
    record(rb.returncode == 0, "preset_build_check", (rb.stderr or rb.stdout).strip()[:200])
    persona_txt = (REPO / "dsh-guosai-preset" / "persona.md").read_text(encoding="utf-8").replace("\r\n", "\n").rstrip("\n")
    record(len(persona_txt) < 4200, "persona_budget", f"chars={len(persona_txt)}")

    # 5: Plugin engines.dsh
    pkg = json.loads((REPO / "dsh-ctf" / "package.json").read_text(encoding="utf-8"))
    engine = str((pkg.get("engines") or {}).get("dsh") or "")
    record("0.4.0-rc.1" in engine and "0.3.0-rc.2" in engine, "engines_dsh", engine)
    record("CarpSec" in str(pkg.get("author") or "") or "CarpSec" in str(pkg.get("description") or ""), "carpsec_manifest_credit", str(pkg.get("author")))

    # 6: Zero window.confirm( in client.js
    client_js = (REPO / "dsh-ctf" / "client.js").read_text(encoding="utf-8")
    record("window.confirm(" not in client_js, "zero_window_confirm", "found window.confirm(")

    # 8: MCP stdio JSON-RPC initialize + tools/list == 28 tools
    mcp_py = REPO / "dsh-guosai-preset" / "tools" / "vanguard_mcp.py"
    reqs = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1.0"}}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n"
    )
    rm = subprocess.run(
        [sys.executable, "-I", str(mcp_py)],
        input=reqs, capture_output=True, text=True, encoding="utf-8", timeout=20,
    )
    tools_count = 0
    for line in rm.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if obj.get("id") == 2 and isinstance(obj.get("result", {}).get("tools"), list):
            tools_count = len(obj["result"]["tools"])
            break
    record(rm.returncode == 0 and tools_count == 28, "mcp_28_tools", f"rc={rm.returncode} tools={tools_count} stderr={rm.stderr[:160]}")

    summary = {
        "ok": len(errors) == 0,
        "checks_passed": checks_passed,
        "errors": errors,
        "py_compiled": py_count,
        "js_checked": js_count,
        "json_parsed": json_count,
        "md_links_verified": link_count,
        "persona_chars": len(persona_txt),
        "mcp_tools": tools_count,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
