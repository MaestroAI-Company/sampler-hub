"""Build the native sampler-hub-client library and generate UniFFI Python bindings."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PKG = HERE / "src" / "sampler_client"


def lib_filename() -> str:
    if sys.platform == "win32":
        return "sampler_hub_client.dll"
    if sys.platform == "darwin":
        return "libsampler_hub_client.dylib"
    return "libsampler_hub_client.so"


def main() -> None:
    profile = "release" if "--release" in sys.argv else "debug"
    args = ["cargo", "build", "-p", "sampler-hub-client"]
    if profile == "release":
        args.append("--release")
    subprocess.run(args, cwd=ROOT, check=True)

    lib_path = ROOT / "target" / profile / lib_filename()
    PKG.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "cargo",
            "run",
            "-q",
            "-p",
            "uniffi-bindgen",
            "--",
            "generate",
            "--library",
            str(lib_path),
            "--language",
            "python",
            "--out-dir",
            str(PKG),
        ],
        cwd=ROOT,
        check=True,
    )
    shutil.copy2(lib_path, PKG / lib_path.name)
    shutil.copy2(HERE / "authorize.py", PKG / "authorize.py")
    init_file = PKG / "__init__.py"
    init_file.write_text(
        "from .sampler_hub_client import *  # noqa: F401,F403\n"
        "from .authorize import AuthorizeResult, authorize  # noqa: F401\n",
        encoding="utf-8",
    )
    print(f"Built Python SDK in {PKG}")


if __name__ == "__main__":
    main()
