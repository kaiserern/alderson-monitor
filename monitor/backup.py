#!/usr/bin/env python3
"""SQLite online backup with integrity check, gzip, checksum and rotation."""
from __future__ import annotations

import argparse
import glob
import gzip
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import time


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="/var/lib/alderson/alderson.db")
    parser.add_argument("--out-dir", default="/var/backups/alderson")
    parser.add_argument("--keep", type=int, default=14)
    args = parser.parse_args()
    os.makedirs(args.out_dir, mode=0o700, exist_ok=True)
    os.chmod(args.out_dir, 0o700)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
    tmp = os.path.join(args.out_dir, f".tmp-{stamp}-{os.getpid()}.db")
    final = os.path.join(args.out_dir, f"alderson-{stamp}.db.gz")
    checksum_path = final + ".sha256"
    try:
        src = sqlite3.connect(args.db, timeout=30)
        dst = sqlite3.connect(tmp)
        try:
            src.backup(dst)
            integrity = str(dst.execute("PRAGMA integrity_check").fetchone()[0])
        finally:
            dst.close()
            src.close()
        if integrity != "ok":
            raise RuntimeError(f"integrity_check failed: {integrity}")
        with open(tmp, "rb") as fin, gzip.open(final, "wb", compresslevel=6) as fout:
            shutil.copyfileobj(fin, fout, length=1024 * 1024)
        os.chmod(final, 0o600)
        digest = sha256_file(final)
        with open(checksum_path, "w", encoding="utf-8") as fh:
            fh.write(f"{digest}  {os.path.basename(final)}\n")
        os.chmod(checksum_path, 0o600)
        size = os.path.getsize(final)
        # Rotate old backups.
        backups = sorted(glob.glob(os.path.join(args.out_dir, "alderson-*.db.gz")))
        for old in backups[:-args.keep] if args.keep > 0 else []:
            for path in (old, old + ".sha256"):
                try:
                    os.remove(path)
                except OSError:
                    pass
        summary = {
            "ts": time.time(),
            "file": final,
            "bytes": size,
            "sha256": digest,
            "integrity": integrity,
            "keep": args.keep,
            "ok": True,
        }
        conn = sqlite3.connect(args.db, timeout=15)
        try:
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('last_backup', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps(summary, ensure_ascii=False, separators=(",", ":")),),
            )
            conn.commit()
        finally:
            conn.close()
        print(json.dumps(summary, ensure_ascii=False), flush=True)
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False), flush=True)
        try:
            conn = sqlite3.connect(args.db, timeout=15)
            try:
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES('last_backup', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (json.dumps({"ts": time.time(), "ok": False, "error": f"{type(exc).__name__}: {exc}"}),),
                )
                conn.commit()
            finally:
                conn.close()
        except Exception:
            pass
        return 1
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
