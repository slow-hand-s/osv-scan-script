"""
osv_scan.py
C ドライブを走査して requirements.txt / venv の installed-files から
Python パッケージ一覧を収集し、また package.json / package-lock.json から
npm パッケージ一覧を収集して、OSV API でまとめてスキャンするスクリプト。

使い方:
    python osv_scan.py
    python osv_scan.py --root C:\\ --output report.json
    python osv_scan.py --root C:\\projects  # 特定ディレクトリ以下に絞る
    python osv_scan.py --upload \\\\fileserver\\share\\osv_reports
    python osv_scan.py --no-python   # Python パッケージをスキップ
    python osv_scan.py --no-npm      # npm パッケージをスキップ

アップロード方式（--upload で指定）:
    UNC パス  : \\\\server\\share\\dir   （ドメイン参加PCならAD認証で自動）
    ローカル  : C:\\reports              （ローカルフォルダへのコピーも可）

依存: 標準ライブラリのみ（requests 不要 / urllib 使用）
"""

import argparse
import json
import re
import shutil
import sys
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

# 走査から除外するディレクトリ（時間節約 & アクセスエラー回避）
SKIP_DIRS = {
    "Windows",
    "Program Files",
    "Program Files (x86)",
    "$Recycle.Bin",
    "System Volume Information",
    "Recovery",
    "PerfLogs",
    "MsoCache",
    "OneDriveTemp",
    "__pycache__",
    ".git",
    "node_modules",
}


# ── Python パッケージ収集 ───────────────────────────────────────

def parse_requirements(path: Path) -> list[dict]:
    """requirements.txt からパッケージ名とバージョンを取得する"""
    packages = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return packages

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # ==, >=, <=, ~= などのバージョン指定を分離
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:==\s*([^\s,;]+))?", line)
        if m:
            name = m.group(1).lower()
            version = m.group(2) or ""
            packages.append({
                "name": name,
                "version": version,
                "source": str(path),
                "ecosystem": "PyPI",
            })
    return packages


def parse_venv_metadata(venv_dir: Path) -> list[dict]:
    """
    venv/Lib/site-packages/<pkg>-<ver>.dist-info/METADATA から
    パッケージ名・バージョンを取得する。
    """
    packages = []
    site_packages = venv_dir / "Lib" / "site-packages"
    if not site_packages.is_dir():
        return packages

    for dist_info in site_packages.glob("*.dist-info"):
        metadata_file = dist_info / "METADATA"
        if not metadata_file.is_file():
            continue
        name = version = ""
        try:
            for line in metadata_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("Name:"):
                    name = line.split(":", 1)[1].strip().lower()
                elif line.startswith("Version:"):
                    version = line.split(":", 1)[1].strip()
                if name and version:
                    break
        except OSError:
            continue
        if name:
            packages.append({
                "name": name,
                "version": version,
                "source": str(venv_dir),
                "ecosystem": "PyPI",
            })
    return packages


# ── npm パッケージ収集 ─────────────────────────────────────────

def parse_package_lock(path: Path) -> list[dict]:
    """
    package-lock.json (v2/v3) の packages フィールドからパッケージ一覧を取得する。
    v1 形式 (dependencies フィールド) にも対応。
    node_modules/ 配下の実インストール情報を使うため精度が高い。
    """
    packages = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return packages

    lock_version = data.get("lockfileVersion", 1)

    if lock_version >= 2 and "packages" in data:
        # v2/v3: "packages" キー。キー名が "node_modules/xxx" 形式
        for pkg_path, info in data["packages"].items():
            if not pkg_path:
                # "" キーはルートパッケージ自身
                continue
            # "node_modules/foo" → "foo"
            # "node_modules/foo/node_modules/bar" → "bar" (スコープ対応)
            name = pkg_path.rsplit("node_modules/", 1)[-1]
            version = info.get("version", "")
            if name:
                packages.append({
                    "name": name,
                    "version": version,
                    "source": str(path),
                    "ecosystem": "npm",
                })
    else:
        # v1: "dependencies" キー（再帰的にネストしている場合あり）
        def _extract_deps(deps: dict, source: str):
            for name, info in deps.items():
                version = info.get("version", "")
                packages.append({
                    "name": name,
                    "version": version,
                    "source": source,
                    "ecosystem": "npm",
                })
                # ネストした dependencies
                nested = info.get("dependencies", {})
                if nested:
                    _extract_deps(nested, source)

        deps = data.get("dependencies", {})
        if deps:
            _extract_deps(deps, str(path))

    return packages


def parse_package_json(path: Path) -> list[dict]:
    """
    package.json の dependencies / devDependencies からパッケージ一覧を取得する。
    package-lock.json が同階層にある場合はそちらを優先するため、
    通常はフォールバックとして呼ばれる。
    バージョンは semver range のまま保持し、OSV には渡さない（no_version 扱い）。
    """
    packages = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return packages

    def _add(deps: dict):
        for name, version_range in deps.items():
            # "^1.2.3", "~1.2.3", ">=1.0.0", "*" などは正確なバージョン不明
            # 正確な semver のみ抽出（例: "1.2.3"）
            m = re.match(r"^(\d+\.\d+\.\d+[\w.\-]*)$", version_range.lstrip("v"))
            version = m.group(1) if m else ""
            packages.append({
                "name": name,
                "version": version,
                "source": str(path),
                "ecosystem": "npm",
            })

    _add(data.get("dependencies", {}))
    _add(data.get("devDependencies", {}))
    return packages


# ── ドライブ走査 ───────────────────────────────────────────────

def walk_drive(
    root: Path,
    scan_python: bool = True,
    scan_npm: bool = True,
) -> tuple[list[dict], list[str]]:
    """root 以下を再帰走査し、パッケージ情報リストとスキャン対象パスを返す"""
    all_packages: list[dict] = []
    scanned_paths: list[str] = []

    def _walk(directory: Path, depth: int = 0):
        if depth > 20:
            return
        try:
            entries = list(directory.iterdir())
        except (PermissionError, OSError):
            return

        # このディレクトリで package-lock.json を先に処理したか記録
        has_lock: bool = False

        for entry in entries:
            if entry.name in SKIP_DIRS:
                continue
            if entry.is_symlink():
                continue

            if entry.is_dir():
                if scan_python and (entry / "pyvenv.cfg").exists():
                    pkgs = parse_venv_metadata(entry)
                    if pkgs:
                        print(f"  [venv]   {entry}  ({len(pkgs)} packages)")
                        scanned_paths.append(str(entry))
                        all_packages.extend(pkgs)
                    continue
                _walk(entry, depth + 1)

            elif entry.is_file():
                if scan_python and entry.name == "requirements.txt":
                    pkgs = parse_requirements(entry)
                    if pkgs:
                        print(f"  [reqs]   {entry}  ({len(pkgs)} packages)")
                        scanned_paths.append(str(entry))
                        all_packages.extend(pkgs)

                elif scan_npm and entry.name == "package-lock.json":
                    pkgs = parse_package_lock(entry)
                    if pkgs:
                        print(f"  [lock]   {entry}  ({len(pkgs)} packages)")
                        scanned_paths.append(str(entry))
                        all_packages.extend(pkgs)
                        has_lock = True

        # package-lock.json がなかった場合のみ package.json を使う
        if scan_npm and not has_lock:
            pkg_json = directory / "package.json"
            if pkg_json.is_file():
                pkgs = parse_package_json(pkg_json)
                if pkgs:
                    print(f"  [pkg]    {pkg_json}  ({len(pkgs)} packages)")
                    scanned_paths.append(str(pkg_json))
                    all_packages.extend(pkgs)

    print(f"\n▶ {root} を走査中...\n")
    _walk(root)
    return all_packages, scanned_paths


# ── OSV API ────────────────────────────────────────────────────

def build_osv_queries(packages: list[dict]) -> list[dict]:
    queries = []
    for pkg in packages:
        q: dict = {
            "package": {
                "name": pkg["name"],
                "ecosystem": pkg.get("ecosystem", "PyPI"),
            }
        }
        if pkg.get("version"):
            q["version"] = pkg["version"]
        queries.append(q)
    return queries


def osv_batch_query(queries: list[dict], batch_size: int = 1000) -> list[dict]:
    """OSV /v1/querybatch を呼び出す（1000件ずつ分割）"""
    results = []
    for i in range(0, len(queries), batch_size):
        chunk = queries[i : i + batch_size]
        payload = json.dumps({"queries": chunk}).encode()
        req = urllib.request.Request(
            OSV_BATCH_URL,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read())
                results.extend(data.get("results", []))
        except urllib.error.HTTPError as e:
            print(f"  [ERROR] OSV API HTTP {e.code}: {e.reason}", file=sys.stderr)
            results.extend([{}] * len(chunk))
        except urllib.error.URLError as e:
            print(f"  [ERROR] OSV API 接続失敗: {e.reason}", file=sys.stderr)
            results.extend([{}] * len(chunk))
    return results


# ── レポート生成 ───────────────────────────────────────────────

def build_report(packages: list[dict], osv_results: list[dict]) -> dict:
    vulnerable = []
    clean = []
    no_version = []
    all_packages = []

    for pkg, result in zip(packages, osv_results):
        vulns = result.get("vulns", [])
        entry = {
            "name": pkg["name"],
            "version": pkg.get("version") or "(unspecified)",
            "source": pkg["source"],
            "ecosystem": pkg.get("ecosystem", "PyPI"),
        }
        if not pkg.get("version"):
            no_version.append(entry)
            all_packages.append({**entry, "status": "no_version"})
        elif vulns:
            entry["vulnerabilities"] = [
                {
                    "id": v.get("id"),
                    "summary": v.get("summary", ""),
                    "severity": _extract_severity(v),
                    "fixed_in": _extract_fixed(v),
                }
                for v in vulns
            ]
            vulnerable.append(entry)
            all_packages.append({**entry, "status": "vulnerable"})
        else:
            clean.append(entry)
            all_packages.append({**entry, "status": "clean"})

    # エコシステム別サマリー
    def _count_by_eco(pkg_list: list[dict]) -> dict:
        counts: dict[str, int] = {}
        for p in pkg_list:
            eco = p.get("ecosystem", "PyPI")
            counts[eco] = counts.get(eco, 0) + 1
        return counts

    return {
        "summary": {
            "total_packages": len(packages),
            "vulnerable": len(vulnerable),
            "clean": len(clean),
            "no_version": len(no_version),
            "by_ecosystem": _count_by_eco(all_packages),
            "vulnerable_by_ecosystem": _count_by_eco(vulnerable),
        },
        "all_packages": sorted(all_packages, key=lambda x: (x["ecosystem"], x["name"])),
    }


def _extract_severity(vuln: dict) -> str:
    for sev in vuln.get("severity", []):
        if sev.get("type") == "CVSS_V3":
            return sev.get("score", "")
    return ""


def _extract_fixed(vuln: dict) -> str:
    for affected in vuln.get("affected", []):
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                fixed = event.get("fixed")
                if fixed:
                    return fixed
    return ""


def print_summary(report: dict):
    s = report["summary"]
    print("\n" + "=" * 60)
    print("  OSV スキャン結果サマリー")
    print("=" * 60)
    print(f"  合計パッケージ数  : {s['total_packages']}")
    print(f"  脆弱性あり        : {s['vulnerable']}")
    print(f"  問題なし          : {s['clean']}")
    print(f"  バージョン未指定  : {s['no_version']}")

    # エコシステム別内訳
    by_eco = s.get("by_ecosystem", {})
    if by_eco:
        print("\n  ─ エコシステム別 ─")
        for eco, cnt in sorted(by_eco.items()):
            vuln_cnt = s.get("vulnerable_by_ecosystem", {}).get(eco, 0)
            print(f"    {eco:<10}: {cnt} パッケージ  (脆弱性あり: {vuln_cnt})")

    print("=" * 60)

    vuln_pkgs = [p for p in report["all_packages"] if p.get("status") == "vulnerable"]
    if vuln_pkgs:
        print("\n⚠️  脆弱なパッケージ:\n")
        for pkg in vuln_pkgs:
            eco_label = f"[{pkg['ecosystem']}]"
            print(f"  {eco_label} {pkg['name']}=={pkg['version']}  ({pkg['source']})")
            for v in pkg.get("vulnerabilities", []):
                sev = f"  severity={v['severity']}" if v["severity"] else ""
                fix = f"  fixed={v['fixed_in']}" if v["fixed_in"] else ""
                print(f"    - {v['id']}: {v['summary'][:80]}{sev}{fix}")
    else:
        print("\n✅ 脆弱なパッケージは見つかりませんでした。")


# ── ファイルサーバーアップロード ───────────────────────────────

def upload_report(local_path: Path, dest_dir: str) -> bool:
    """
    レポートをファイルサーバー（UNCパスまたはローカルパス）にコピーする。
    タイムスタンプをファイル名に付与して上書き衝突を防ぐ。
    """
    dest = Path(dest_dir)
    try:
        dest.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        print(f"  [ERROR] アップロード先へのアクセス権がありません: {dest}", file=sys.stderr)
        return False
    except OSError as e:
        print(f"  [ERROR] アップロード先ディレクトリの作成に失敗: {e}", file=sys.stderr)
        return False

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest_file = dest / f"{local_path.stem}_{ts}{local_path.suffix}"

    try:
        shutil.copy2(local_path, dest_file)
        print(f"\n📤 アップロード完了: {dest_file}")
        return True
    except PermissionError:
        print(f"  [ERROR] ファイルの書き込み権限がありません: {dest_file}", file=sys.stderr)
    except OSError as e:
        print(f"  [ERROR] アップロード失敗: {e}", file=sys.stderr)
    return False


# ── エントリポイント ───────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSV API を使って Python / npm パッケージをスキャンする"
    )
    parser.add_argument(
        "--root", default="C:\\", help="走査ルートディレクトリ (default: C:\\)"
    )
    parser.add_argument(
        "--output", default="osv_report.json", help="JSON レポートの出力先 (default: osv_report.json)"
    )
    parser.add_argument(
        "--upload",
        default="",
        help="レポートのアップロード先 (例: \\\\\\\\fileserver\\\\share\\\\osv_reports)",
    )
    parser.add_argument(
        "--no-python", action="store_true", help="Python パッケージのスキャンをスキップ"
    )
    parser.add_argument(
        "--no-npm", action="store_true", help="npm パッケージのスキャンをスキップ"
    )
    args = parser.parse_args()

    scan_python = not args.no_python
    scan_npm = not args.no_npm

    if not scan_python and not scan_npm:
        print("[ERROR] --no-python と --no-npm を両方指定するとスキャン対象がありません。", file=sys.stderr)
        sys.exit(1)

    root = Path(args.root)
    if not root.exists():
        print(f"[ERROR] 指定パスが存在しません: {root}", file=sys.stderr)
        sys.exit(1)

    eco_label = []
    if scan_python:
        eco_label.append("Python(PyPI)")
    if scan_npm:
        eco_label.append("npm")
    print(f"対象エコシステム: {', '.join(eco_label)}")

    # 1. パッケージ収集
    packages, scanned_paths = walk_drive(root, scan_python=scan_python, scan_npm=scan_npm)
    if not packages:
        print("\n対象パッケージが見つかりませんでした。")
        sys.exit(0)

    # 重複除去（同名・同バージョン・同ソース・同エコシステム）
    seen = set()
    unique_packages = []
    for p in packages:
        key = (p["name"], p.get("version", ""), p["source"], p.get("ecosystem", "PyPI"))
        if key not in seen:
            seen.add(key)
            unique_packages.append(p)
    packages = unique_packages

    print(f"\n合計 {len(packages)} パッケージを OSV API に問い合わせます...")

    # 2. OSV スキャン
    queries = build_osv_queries(packages)
    osv_results = osv_batch_query(queries)

    # 3. レポート生成
    report = build_report(packages, osv_results)
    report["scanned_paths"] = scanned_paths

    # 4. 出力
    output_path = Path(args.output)
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print_summary(report)
    print(f"\n📄 詳細レポート: {output_path.resolve()}")

    # 5. ファイルサーバーへアップロード（--upload 指定時のみ）
    if args.upload:
        upload_report(output_path, args.upload)


if __name__ == "__main__":
    main()
