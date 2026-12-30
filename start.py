import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
REQS = ROOT / "requirements.txt"
MAIN = ROOT / "main.py"
SRC = ROOT / "src" / "cipherion_cli"

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

UTF8 = "utf" in (getattr(sys.stdout, "encoding", "") or "").lower()
ANSI = sys.stdout.isatty() and "NO_COLOR" not in os.environ

if ANSI and os.name == "nt":
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        h, mode = k32.GetStdHandle(-11), ctypes.c_uint32()
        if k32.GetConsoleMode(h, ctypes.byref(mode)):
            k32.SetConsoleMode(h, mode.value | 0x0004)
    except Exception:
        ANSI = False

TAGS = {"OK": ("\033[1;92m", "✓"), "FAIL": ("\033[1;91m", "✗"), "INFO": ("\033[1;93m", "•")}


def say(tag: str, msg: str) -> None:
    col, mark = TAGS.get(tag, ("\033[1;37m", ""))
    label = f"[{mark} {tag}]" if (UTF8 and mark) else f"[{tag}]"
    print(f"{col}{label}\033[0m {msg}" if ANSI else f"{label} {msg}", flush=True)


def run(cmd: list[str], capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=ROOT, text=True, encoding="utf-8", errors="replace", capture_output=capture)


def venvpy() -> Path:
    return VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def pyok(py: Path) -> bool:
    if not py.is_file():
        return False
    try:
        return run([str(py), "-c", "import sys, sqlite3; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)"], capture=True).returncode == 0
    except OSError:
        return False


def haspip(py: Path) -> bool:
    try:
        return run([str(py), "-m", "pip", "--version"], capture=True).returncode == 0
    except OSError:
        return False


def checkroot() -> None:
    if sys.version_info < (3, 12):
        raise RuntimeError(f"Python 3.12+ required (found {sys.version_info.major}.{sys.version_info.minor}).")
    for p, label in ((MAIN, "main.py"), (SRC, "src/cipherion_cli directory"), (REQS, "requirements.txt")):
        if not p.exists():
            raise RuntimeError(f"Missing {label} in project root.")


def findpy() -> Path:
    if Path(sys.prefix).resolve() == VENV.resolve():
        # Keep symlink unresolved so Python retains pyvenv.cfg context
        cur = Path(sys.executable)
        if not pyok(cur):
            raise RuntimeError("Active .venv Python is invalid or missing sqlite3 support.")
        return cur

    py = venvpy()
    if (VENV.exists() or py.is_symlink()) and not pyok(py):
        say("INFO", "Existing .venv is broken or outdated, recreating...")
        shutil.rmtree(VENV, ignore_errors=True)

    if not py.exists():
        say("INFO", "Creating .venv...")
        try:
            res = run([sys.executable, "-m", "venv", str(VENV)], capture=True)
        except OSError as err:
            raise RuntimeError(f"Could not create .venv: {err}") from err
        if res.returncode != 0:
            raise RuntimeError("Failed to create .venv. On Debian/Ubuntu install python3-venv.")

    if not pyok(py):
        raise RuntimeError("Virtual environment Python is unusable or missing sqlite3 support.")
    if not haspip(py):
        say("INFO", "Bootstrapping pip inside .venv...")
        res = run([str(py), "-m", "ensurepip", "--upgrade"], capture=True)
        if res.returncode != 0 or not haspip(py):
            raise RuntimeError("pip is unavailable inside .venv.")
    return py


def readreqs() -> list[tuple[str, str]]:
    raw = REQS.read_bytes()
    try:
        text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig")
    except UnicodeDecodeError as err:
        raise RuntimeError("requirements.txt encoding is unreadable.") from err

    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        if "==" in line and not any(op in line for op in ("!=", ">=", "<=", "~=")):
            name, ver = line.split("==", 1)
            out.append((name.split("[", 1)[0].strip(), ver.strip()))
        else:
            out.append((re.split(r"[<>=!~;\[]", line, maxsplit=1)[0].strip(), ""))
    return out


def pkgok(py: Path, reqs: list[tuple[str, str]]) -> bool:
    code = (
        "import importlib.metadata as m, json, re, sys;"
        "norm=lambda s: re.sub(r'[-_.]+','-',s).lower();"
        "bad=[n for n,v in json.loads(sys.argv[1]) if (m.version(norm(n))!=v if v else not m.version(norm(n)))];"
        "sys.exit(1 if bad else 0)"
    )
    try:
        return run([str(py), "-c", code, json.dumps(reqs)], capture=True).returncode == 0
    except OSError:
        return False


def instpkgs(py: Path, force: bool = False) -> None:
    reqs = readreqs()
    if not reqs:
        say("OK", "No packages listed in requirements.txt.")
        return
    if not force and pkgok(py, reqs):
        say("OK", "Packages already up to date.")
        return
    say("INFO", "Installing required packages...")
    res = run([str(py), "-m", "pip", "install", "--no-input", "--disable-pip-version-check", "-r", str(REQS)])
    if res.returncode != 0:
        raise RuntimeError("Package installation failed. Check internet connection or proxy settings.")
    chk = run([str(py), "-m", "pip", "check"], capture=True)
    if chk.returncode != 0:
        raise RuntimeError(f"Dependency conflict detected: {chk.stdout.strip() or chk.stderr.strip()}")
    say("OK", "Packages installed and verified.")


def checkfiles(py: Path) -> None:
    files = [str(MAIN)] + [str(p) for p in sorted(SRC.rglob("*.py")) if "__pycache__" not in p.parts]
    res = run([str(py), "-m", "py_compile", *files], capture=True)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or "Syntax check failed.")
    say("OK", "Source checks passed.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Setup and launch cipherion-cli.")
    ap.add_argument("--check", action="store_true", help="Run checks only without starting the app")
    ap.add_argument("--reinstall", action="store_true", help="Force reinstall of requirements.txt")
    args = ap.parse_args()

    try:
        checkroot()
        py = findpy()
        instpkgs(py, force=args.reinstall)
        checkfiles(py)
    except KeyboardInterrupt:
        print()
        say("INFO", "Cancelled.")
        return 130
    except RuntimeError as err:
        say("FAIL", str(err))
        return 1

    if args.check:
        say("OK", "All checks passed.")
        return 0

    try:
        return subprocess.run([str(py), str(MAIN)], cwd=ROOT).returncode
    except KeyboardInterrupt:
        return 130
    except OSError as err:
        say("FAIL", f"Failed to launch main.py: {err}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
