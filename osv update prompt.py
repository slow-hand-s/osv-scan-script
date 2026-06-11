"""
osv_update_prompt.py

osv_scan.py が出力したレポート(JSON)を読み込み、修正バージョンが存在する
脆弱パッケージをローカルでポップアップ表示し、ユーザーが選択した
パッケージのみを更新する。

更新方法:
    - npm (package-lock.json があるプロジェクト): `npm audit fix` を実行
      （メジャーアップデートが必要なものは --force を使わず、自動修正できない
        ものとして別途報告する）
    - Python (venv): `pip install <pkg>==<fixed_version>` を個別実行し、
      最後に `pip check` で依存整合性を確認する

承諾は tkinter のローカルポップアップで取得する。
更新結果は「成功/失敗」のみをポップアップ表示し、詳細はログファイル
(osv_update_<timestamp>.log) に出力する。

依存: 標準ライブラリのみ (tkinter, subprocess, json, logging, pathlib)

使い方:
    python osv_update_prompt.py --report osv_report_xxx.json
    python osv_update_prompt.py --report osv_report_xxx.json --severity high
"""

import argparse
import json
import logging
import subprocess
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

try:
    import tkinter as tk
    from tkinter import ttk, messagebox
except ImportError:
    tk = None


# ── severity フィルタ（osv_scan.py と同じ基準） ─────────────────

def _severity_level(score: str) -> str:
    try:
        s = float(score)
    except (ValueError, TypeError):
        return "unknown"
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    return "low"


_SEVERITY_THRESHOLDS = {
    "all": {"critical", "high", "medium", "low", "unknown"},
    "high": {"critical", "high"},
    "critical": {"critical"},
}


# ── 更新候補の抽出 ───────────────────────────────────────────────

def collect_update_candidates(report: dict, severity: str) -> list[dict]:
    """
    レポートから「fixed_in が存在する脆弱パッケージ」を抽出する。
    戻り値の各要素:
        {
            "name": str,
            "ecosystem": "PyPI" | "npm",
            "current_version": str,
            "fixed_version": str,
            "source": str,          # requirements.txt / package-lock.json / venv のパス
            "vuln_ids": [str, ...],
            "max_severity": str,    # critical/high/medium/low/unknown
        }
    fixed_in が複数ある場合は、最大バージョン文字列をそのまま採用する
    （厳密なsemver比較はせず文字列の中で最後に出現したものを使う簡易実装）。
    """
    allowed = _SEVERITY_THRESHOLDS.get(severity, _SEVERITY_THRESHOLDS["all"])
    candidates = []

    for pkg in report.get("all_packages", []):
        if pkg.get("status") != "vulnerable":
            continue

        vulns = pkg.get("vulnerabilities", [])
        # severity フィルタを通過する脆弱性のみ
        relevant = [v for v in vulns if _severity_level(v.get("severity", "")) in allowed]
        if not relevant:
            continue

        # fixed_in がある脆弱性のみを対象にする
        fixable = [v for v in relevant if v.get("fixed_in")]
        if not fixable:
            continue

        fixed_versions = [v["fixed_in"] for v in fixable]
        # 最も新しそうなものを選ぶ（簡易: 文字列ソートの最大値）
        fixed_version = sorted(fixed_versions)[-1]

        severities = [_severity_level(v.get("severity", "")) for v in relevant]
        max_sev = "unknown"
        for level in ("critical", "high", "medium", "low"):
            if level in severities:
                max_sev = level
                break

        candidates.append({
            "name": pkg["name"],
            "ecosystem": pkg.get("ecosystem", "PyPI"),
            "current_version": pkg.get("version", ""),
            "fixed_version": fixed_version,
            "source": pkg.get("source", ""),
            "vuln_ids": [v["id"] for v in fixable],
            "max_severity": max_sev,
        })

    return candidates


# ── pip 更新 ──────────────────────────────────────────────────

def find_venv_python(source_path: str) -> Path | None:
    """
    パッケージの source パス（venvディレクトリのパス、または
    requirements.txt のパス）から venv 内の python.exe を探す。
    見つからない場合は None。
    """
    p = Path(source_path)

    # source が venv ディレクトリそのものの場合
    candidates = [p]
    # source が requirements.txt 等のファイルの場合は親ディレクトリも見る
    candidates.append(p.parent)

    for base in candidates:
        for sub in (base, *base.glob("*")):
            py = sub / "Scripts" / "python.exe"  # Windows venv
            if py.is_file():
                return py
            py = sub / "bin" / "python"  # 念のため (POSIX)
            if py.is_file():
                return py
    return None


def pip_update(python_exe: Path, name: str, fixed_version: str, logger: logging.Logger) -> bool:
    """pip install <name>==<fixed_version> を実行し、成功なら True を返す"""
    cmd = [str(python_exe), "-m", "pip", "install", f"{name}=={fixed_version}"]
    logger.info(f"実行: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        logger.error(f"  タイムアウト: {name}")
        return False
    except OSError as e:
        logger.error(f"  実行失敗: {e}")
        return False

    logger.info(f"  stdout:\n{result.stdout}")
    if result.stderr:
        logger.info(f"  stderr:\n{result.stderr}")

    if result.returncode != 0:
        logger.error(f"  pip install 失敗 (returncode={result.returncode}): {name}=={fixed_version}")
        return False

    logger.info(f"  成功: {name}=={fixed_version}")
    return True


def pip_check(python_exe: Path, logger: logging.Logger) -> tuple[bool, str]:
    """pip check を実行し、(問題なしか, 出力テキスト) を返す"""
    cmd = [str(python_exe), "-m", "pip", "check"]
    logger.info(f"実行: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (subprocess.TimeoutExpired, OSError) as e:
        logger.error(f"  pip check 実行失敗: {e}")
        return False, str(e)

    output = (result.stdout or "") + (result.stderr or "")
    logger.info(f"  pip check 結果:\n{output}")
    return result.returncode == 0, output


# ── npm 更新 (npm audit fix) ────────────────────────────────────

def find_npm_project_dir(source_path: str) -> Path | None:
    """
    package-lock.json / package.json の親ディレクトリを返す。
    """
    p = Path(source_path)
    if p.is_file():
        return p.parent
    if p.is_dir():
        return p
    return None


def npm_audit_fix(project_dir: Path, logger: logging.Logger) -> tuple[bool, str]:
    """
    `npm audit fix` を実行する（--force は使わない = メジャー更新は対象外）。
    戻り値: (成功したか, 出力テキスト)
    """
    cmd = ["npm", "audit", "fix"]
    logger.info(f"実行: {' '.join(cmd)} (cwd={project_dir})")
    try:
        result = subprocess.run(
            cmd, cwd=str(project_dir), capture_output=True, text=True,
            timeout=900, shell=True,  # Windows で npm.cmd を解決するため shell=True
        )
    except subprocess.TimeoutExpired:
        logger.error("  タイムアウト: npm audit fix")
        return False, "timeout"
    except OSError as e:
        logger.error(f"  実行失敗: {e}")
        return False, str(e)

    output = (result.stdout or "") + (result.stderr or "")
    logger.info(f"  npm audit fix 出力:\n{output}")

    if result.returncode != 0:
        logger.error(f"  npm audit fix 失敗 (returncode={result.returncode})")
        return False, output

    logger.info("  npm audit fix 完了")
    return True, output


def npm_audit_remaining(project_dir: Path, logger: logging.Logger) -> str:
    """
    npm audit fix 後、メジャー更新が必要で自動修正できなかった脆弱性を確認する。
    （--json で取得し、件数のみログに残す）
    """
    cmd = ["npm", "audit", "--json"]
    try:
        result = subprocess.run(
            cmd, cwd=str(project_dir), capture_output=True, text=True,
            timeout=300, shell=True,
        )
    except (subprocess.TimeoutExpired, OSError) as e:
        logger.warning(f"  npm audit (確認用) 実行失敗: {e}")
        return ""

    try:
        data = json.loads(result.stdout or "{}")
        meta = data.get("metadata", {}).get("vulnerabilities", {})
        summary = ", ".join(f"{k}={v}" for k, v in meta.items() if v)
        logger.info(f"  npm audit fix 後の残存脆弱性: {summary or 'なし'}")
        return summary
    except json.JSONDecodeError:
        logger.warning("  npm audit --json の解析に失敗")
        return ""


# ── GUI ───────────────────────────────────────────────────────

def show_selection_dialog(candidates: list[dict]) -> list[dict]:
    """
    脆弱パッケージ一覧をチェックボックス付きで表示し、
    ユーザーが選択した候補のリストを返す。
    キャンセル時は空リストを返す。
    """
    if tk is None:
        print("[ERROR] tkinter が利用できません。GUI を表示できないため終了します。", file=sys.stderr)
        return []

    root = tk.Tk()
    root.title("OSV 脆弱性アラート - パッケージ更新")
    root.geometry("760x480")

    header = tk.Label(
        root,
        text="以下のパッケージに既知の脆弱性が見つかりました。\n更新したいパッケージにチェックを入れて「更新実行」を押してください。",
        justify="left",
        anchor="w",
        padx=10,
        pady=10,
    )
    header.pack(fill="x")

    container = ttk.Frame(root)
    container.pack(fill="both", expand=True, padx=10, pady=5)

    canvas = tk.Canvas(container)
    scrollbar = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
    scroll_frame = ttk.Frame(canvas)

    scroll_frame.bind(
        "<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
    )
    canvas.create_window((0, 0), window=scroll_frame, anchor="nw")
    canvas.configure(yscrollcommand=scrollbar.set)

    canvas.pack(side="left", fill="both", expand=True)
    scrollbar.pack(side="right", fill="y")

    sev_labels = {
        "critical": "🔴 Critical",
        "high": "🟠 High",
        "medium": "🟡 Medium",
        "low": "🟢 Low",
        "unknown": "⚪ Unknown",
    }

    vars_list = []
    for i, c in enumerate(candidates):
        var = tk.BooleanVar(value=True)
        vars_list.append(var)

        text = (
            f"[{c['ecosystem']}] {c['name']}  "
            f"{c['current_version']} → {c['fixed_version']}\n"
            f"  severity: {sev_labels.get(c['max_severity'], c['max_severity'])}"
            f"  /  {', '.join(c['vuln_ids'])}\n"
            f"  source: {c['source']}"
        )

        cb = ttk.Checkbutton(scroll_frame, text=text, variable=var)
        cb.grid(row=i, column=0, sticky="w", padx=5, pady=4)

    selected: list[dict] = []

    def on_run():
        for c, var in zip(candidates, vars_list):
            if var.get():
                selected.append(c)
        root.destroy()

    def on_cancel():
        root.destroy()

    btn_frame = ttk.Frame(root)
    btn_frame.pack(fill="x", padx=10, pady=10)

    ttk.Button(btn_frame, text="キャンセル", command=on_cancel).pack(side="right", padx=5)
    ttk.Button(btn_frame, text="更新実行", command=on_run).pack(side="right", padx=5)

    root.mainloop()
    return selected


def show_result_popup(success_count: int, fail_count: int, log_path: Path):
    if tk is None:
        print(f"更新完了: 成功 {success_count} 件 / 失敗 {fail_count} 件 (詳細: {log_path})")
        return

    root = tk.Tk()
    root.withdraw()
    if fail_count == 0:
        messagebox.showinfo(
            "OSV パッケージ更新",
            f"更新が完了しました。\n\n成功: {success_count} 件\n失敗: {fail_count} 件\n\n詳細ログ: {log_path}",
        )
    else:
        messagebox.showwarning(
            "OSV パッケージ更新",
            f"更新が完了しました（一部失敗あり）。\n\n成功: {success_count} 件\n失敗: {fail_count} 件\n\n詳細ログ: {log_path}",
        )
    root.destroy()


# ── メイン処理 ───────────────────────────────────────────────────

def setup_logger() -> tuple[logging.Logger, Path]:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = Path(f"osv_update_{ts}.log")

    logger = logging.getLogger("osv_update")
    logger.setLevel(logging.INFO)
    handler = logging.FileHandler(log_path, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(handler)

    return logger, log_path


def apply_updates(selected: list[dict], logger: logging.Logger) -> tuple[int, int]:
    """
    選択されたパッケージを更新する。
    PyPI: 個別 pip install + 最後に pip check
    npm : プロジェクトディレクトリごとに npm audit fix（重複実行を避けるため
          ディレクトリ単位でグループ化）

    戻り値: (成功件数, 失敗件数)
    """
    success = 0
    fail = 0

    # ── PyPI ──
    pypi_items = [c for c in selected if c["ecosystem"] == "PyPI"]
    # venv ごとにグループ化（pip check はvenv単位で1回でよい）
    by_venv: dict[str, list[dict]] = defaultdict(list)
    for c in pypi_items:
        by_venv[c["source"]].append(c)

    for source, items in by_venv.items():
        python_exe = find_venv_python(source)
        if python_exe is None:
            logger.error(f"venv の python が見つかりません: {source}")
            fail += len(items)
            continue

        for c in items:
            ok = pip_update(python_exe, c["name"], c["fixed_version"], logger)
            if ok:
                success += 1
            else:
                fail += 1

        ok_check, output = pip_check(python_exe, logger)
        if not ok_check:
            logger.warning(f"pip check で依存関係の不整合が検出されました ({source})。詳細はログ参照。")

    # ── npm ──
    npm_items = [c for c in selected if c["ecosystem"] == "npm"]
    by_project: dict[str, list[dict]] = defaultdict(list)
    for c in npm_items:
        project_dir = find_npm_project_dir(c["source"])
        key = str(project_dir) if project_dir else c["source"]
        by_project[key].append(c)

    for project_dir_str, items in by_project.items():
        project_dir = Path(project_dir_str)
        if not project_dir.is_dir():
            logger.error(f"npm プロジェクトディレクトリが見つかりません: {project_dir_str}")
            fail += len(items)
            continue

        ok, output = npm_audit_fix(project_dir, logger)
        if ok:
            success += len(items)
            remaining = npm_audit_remaining(project_dir, logger)
            if remaining:
                logger.warning(
                    f"npm audit fix では解消できなかった脆弱性が残っています "
                    f"({project_dir}): {remaining}"
                )
        else:
            fail += len(items)

    return success, fail


def main():
    parser = argparse.ArgumentParser(
        description="osv_scan.py のレポートを基に、脆弱パッケージの更新可否をローカルで確認・実行する"
    )
    parser.add_argument("--report", required=True, help="osv_scan.py が出力した JSON レポートのパス")
    parser.add_argument(
        "--severity", default="all", choices=["all", "high", "critical"],
        help="対象とする最低severity (default: all)",
    )
    args = parser.parse_args()

    report_path = Path(args.report)
    if not report_path.exists():
        print(f"[ERROR] レポートが見つかりません: {report_path}", file=sys.stderr)
        sys.exit(1)

    report = json.loads(report_path.read_text(encoding="utf-8"))

    candidates = collect_update_candidates(report, args.severity)
    if not candidates:
        print("修正可能な脆弱パッケージはありません。")
        return

    selected = show_selection_dialog(candidates)
    if not selected:
        print("更新はキャンセルされました。")
        return

    logger, log_path = setup_logger()
    logger.info(f"更新対象: {len(selected)} 件")
    for c in selected:
        logger.info(f"  - [{c['ecosystem']}] {c['name']} {c['current_version']} -> {c['fixed_version']}")

    success, fail = apply_updates(selected, logger)
    logger.info(f"完了: 成功 {success} 件 / 失敗 {fail} 件")

    show_result_popup(success, fail, log_path)


if __name__ == "__main__":
    main()
