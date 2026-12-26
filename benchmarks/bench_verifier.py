#!/usr/bin/env python3
"""M04 Independent Python Verifier Benchmark (streaming memory-bounded SHA-256 + Ed25519).

Zero bare `assert` statements (`python -O -B` safe).
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "verifier"))

from tekmerion_verifier import verify_independently  # noqa: E402


def _find_node() -> str:
    env_node = os.environ.get("NODE_BIN")
    if env_node and Path(env_node).is_file():
        return env_node
    found = shutil.which("node")
    if found:
        return found
    for cand in ("/usr/local/bin/node", "/usr/bin/node", r"C:\Program Files\nodejs\node.exe"):
        if Path(cand).is_file():
            return cand
    raise RuntimeError("Node.js not found")


def main() -> int:
    node_bin = _find_node()
    results = []
    with tempfile.TemporaryDirectory(prefix="tekmerion_pybench_") as td:
        tmp = Path(td)
        key_dir = tmp / "keys"
        subprocess.run(
            [node_bin, str(REPO_ROOT / "src" / "cli.mjs"), "keygen", "--key-id", "pybench", "--out-dir", str(key_dir)],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        pub_hex = (key_dir / "pybench.pub.hex").read_text(encoding="utf-8").strip()
        priv_pem = key_dir / "pybench.priv.pem"

        for mb in (1, 16, 64):
            target = tmp / f"art_{mb}mb.bin"
            block = b"\x5a" * (1024 * 1024)
            with target.open("wb") as fh:
                for _ in range(mb):
                    fh.write(block)
            manifest_path = tmp / f"m_{mb}.json"
            sig_path = tmp / f"s_{mb}.sig.json"
            subprocess.run(
                [node_bin, str(REPO_ROOT / "src" / "cli.mjs"), "manifest", "--artifact", str(target), "--tests", "b1", "--passed", "b1", "--output", str(manifest_path)],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            subprocess.run(
                [node_bin, str(REPO_ROOT / "src" / "cli.mjs"), "sign-detached", "--manifest", str(manifest_path), "--private-key", str(priv_pem), "--public-key", pub_hex, "--key-id", "pybench", "--output", str(sig_path)],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            m_text = manifest_path.read_text(encoding="utf-8")
            s_text = sig_path.read_text(encoding="utf-8")

            t0 = time.perf_counter()
            rec = verify_independently(artifact_path=target, manifest_text=m_text, signature_text=s_text, trusted_key_text=pub_hex)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if not rec["independent_review"]["verified"]:
                raise RuntimeError(f"Benchmark verification failed for {mb}MB: {rec['errors']}")
            results.append({
                "size_mb": mb,
                "elapsed_ms": round(dt_ms, 2),
                "throughput_mb_s": round(mb / (dt_ms / 1000.0), 2),
                "sha256": rec["artifact"]["items"][0]["sha256"],
            })
            target.unlink()

    out = {
        "schema_version": "zkaedi.tekmerion.verifier_benchmark/0.1.0",
        "runtime": f"python-{platform.python_version()}",
        "platform": f"{platform.system()}-{platform.machine()}",
        "results": results,
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
