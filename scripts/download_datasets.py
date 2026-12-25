"""Download the public datasets used to train AEGIS (standard library only).

Usage (from the project root):
    python scripts/download_datasets.py                 # everything
    python scripts/download_datasets.py --only nsl_kdd,seclists

Downloads are resumable: if a transfer is interrupted, run the same command
again and it continues where it stopped (HTTP Range requests).
A manifest with sizes and SHA-256 checksums is written to
data/public/MANIFEST.json so the exact files used for training are documented.

Sources (all public, no account needed):
  * CIC-IDS2017 "improved" and CSE-CIC-IDS2018 "improved" - corrected versions of the
    Canadian Institute for Cybersecurity datasets, published by KU Leuven DistriNet
    (Engelen et al. 2021, Lanvin et al. 2023): https://intrusion-detection.distrinet-research.be/CNS2022/
  * NSL-KDD - classic benchmark (Tavallaee et al. 2009), GitHub mirror of the UNB files.
  * SecLists - payload & wordlist collection (MIT license), used to diversify lab attacks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ROOT / "data" / "public"
DISTRINET = "https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/"
SECLISTS = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
NSL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/"

DATASETS: dict[str, list[tuple[str, str]]] = {
    "cicids2017_improved": [
        (DISTRINET + "CICIDS2017_improved.zip", "cicids2017_improved/CICIDS2017_improved.zip"),
    ],
    "csecicids2018_improved": [
        (DISTRINET + "CSECICIDS2018_improved.zip", "csecicids2018_improved/CSECICIDS2018_improved.zip"),
    ],
    "nsl_kdd": [
        (NSL + "KDDTrain%2B.txt", "nsl_kdd/KDDTrain+.txt"),
        (NSL + "KDDTest%2B.txt", "nsl_kdd/KDDTest+.txt"),
    ],
    "seclists": [
        (SECLISTS + p, "seclists/" + p.split("/")[-1])
        for p in [
            "Fuzzing/Databases/SQLi/Generic-SQLi.txt",
            "Fuzzing/Databases/SQLi/Generic-BlindSQLi.fuzzdb.txt",
            "Fuzzing/Databases/SQLi/quick-SQLi.txt",
            "Fuzzing/Databases/SQLi/sqli.auth.bypass.txt",
            "Fuzzing/Databases/SQLi/SQLi-Polyglots.txt",
            "Fuzzing/Databases/SQLi/MySQL-SQLi-Login-Bypass.fuzzdb.txt",
            "Fuzzing/XSS/human-friendly/XSS-Jhaddix.txt",
            "Fuzzing/XSS/human-friendly/XSS-BruteLogic.txt",
            "Fuzzing/XSS/human-friendly/XSS-RSNAKE.txt",
            "Fuzzing/XSS/human-friendly/XSS-payloadbox.txt",
            "Fuzzing/XSS/human-friendly/XSS-Cheat-Sheet-PortSwigger.txt",
            "Fuzzing/XSS/human-friendly/XSS-EnDe-evation.txt",
            "Fuzzing/LFI/LFI-Jhaddix.txt",
            "Fuzzing/command-injection-commix.txt",
            "Discovery/Web-Content/common.txt",
            "Passwords/Common-Credentials/10k-most-common.txt",
            "Usernames/top-usernames-shortlist.txt",
            "Usernames/Names/names.txt",
        ]
    ],
}

CHUNK = 1 << 20  # 1 MiB
USER_AGENT = "aegis-lab-dataset-downloader/1.0"


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def remote_size(url: str) -> int | None:
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            value = resp.headers.get("Content-Length")
            return int(value) if value else None
    except (urllib.error.URLError, ValueError):
        return None


def download(url: str, dest: Path, retries: int = 30) -> dict:
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    total = remote_size(url)
    if dest.exists() and (total is None or dest.stat().st_size == total):
        print(f"[skip] {dest.relative_to(ROOT)} already complete ({human(dest.stat().st_size)})", flush=True)
        return {"url": url, "path": str(dest.relative_to(ROOT)), "bytes": dest.stat().st_size}
    attempt = 0
    while True:
        have = part.stat().st_size if part.exists() else 0
        headers = {"User-Agent": USER_AGENT}
        if have:
            headers["Range"] = f"bytes={have}-"
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                if have and resp.status != 206:      # server ignored the range: restart
                    have = 0
                    part.unlink(missing_ok=True)
                mode = "ab" if have else "wb"
                start, last_print = time.time(), 0.0
                done = have
                with open(part, mode) as fh:
                    while True:
                        chunk = resp.read(CHUNK)
                        if not chunk:
                            break
                        fh.write(chunk)
                        done += len(chunk)
                        now = time.time()
                        if now - last_print > 15:
                            speed = (done - have) / max(now - start, 1e-6)
                            pct = f"{100 * done / total:5.1f}%" if total else "  ?  "
                            eta = f"ETA {int((total - done) / speed // 60)} min" if total and speed > 0 else ""
                            print(f"  {dest.name}: {pct} {human(done)} @ {human(speed)}/s {eta}", flush=True)
                            last_print = now
            if total is not None and part.stat().st_size != total:
                raise IOError(f"incomplete transfer ({part.stat().st_size} / {total} bytes)")
            part.replace(dest)
            print(f"[done] {dest.relative_to(ROOT)} ({human(dest.stat().st_size)})", flush=True)
            return {"url": url, "path": str(dest.relative_to(ROOT)), "bytes": dest.stat().st_size}
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 410):
                print(f"[missing] {url} -> HTTP {exc.code}", flush=True)
                return {"url": url, "path": None, "error": f"HTTP {exc.code}"}
            err = exc
        except (urllib.error.URLError, IOError, TimeoutError, ConnectionError) as exc:
            err = exc
        attempt += 1
        if attempt > retries:
            print(f"[failed] {url}: {err}", flush=True)
            return {"url": url, "path": None, "error": str(err)}
        wait = min(60, 2 ** min(attempt, 6))
        print(f"  retry {attempt}/{retries} in {wait}s after error: {err}", flush=True)
        time.sleep(wait)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK * 8), b""):
            h.update(block)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", help="comma-separated dataset names: " + ",".join(DATASETS))
    args = ap.parse_args(argv)
    names = args.only.split(",") if args.only else list(DATASETS)
    unknown = [n for n in names if n not in DATASETS]
    if unknown:
        ap.error(f"unknown dataset(s): {unknown}")

    manifest_path = PUBLIC / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    ok = True
    for name in names:
        print(f"=== {name} ===", flush=True)
        entries = []
        for url, rel in DATASETS[name]:
            info = download(url, PUBLIC / rel)
            if info.get("path"):
                info["sha256"] = sha256(ROOT / info["path"])
            else:
                ok = False
            entries.append(info)
        manifest[name] = {"downloaded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "files": entries}
        PUBLIC.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print("ALL DONE" if ok else "FINISHED WITH ERRORS", flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
