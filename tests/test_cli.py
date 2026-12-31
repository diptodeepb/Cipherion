import os
import re
import subprocess
import sys
from pathlib import Path

from cipherion_cli import __version__
from cipherion_cli.cli import exact

ROOT = Path(__file__).resolve().parent.parent


def _env(vault_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["CIPHERION_CLI_DIR"] = str(vault_dir)
    env["NO_COLOR"] = "1"
    return env


def test_exact_matching() -> None:
    assert exact("DELETE 1", "DELETE 1")
    assert not exact("delete 1", "DELETE 1")
    assert not exact("DELETE 1 ", "DELETE 1")
    assert not exact(" DELETE 1", "DELETE 1")


def test_module_version_and_help() -> None:
    ver = subprocess.run(
        [sys.executable, "-m", "cipherion_cli", "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert f"cipherion-cli {__version__}" in ver.stdout

    hlp = subprocess.run(
        [sys.executable, "-m", "cipherion_cli", "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert "usage: cipherion-cli" in hlp.stdout


def test_root_main_wrapper_version() -> None:
    res = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert f"cipherion-cli {__version__}" in res.stdout


def test_e2e_interactive_encrypt_decrypt_rotate_browse_delete(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vaults"
    secret = "TopSecret!_42"

    # Session 1: Create default vault, encrypt with AES, browse records & vaults, exit
    s1 = subprocess.run(
        [sys.executable, "-m", "cipherion_cli"],
        input=f"\n1\n{secret}\n1\n3\n1\n3\n2\n7\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=_env(vault_dir),
        check=True,
    )
    assert "Vault 'cipherion_cli' created!" in s1.stdout
    ct_match = re.search(r"Encrypted text:\s*(\S+)", s1.stdout)
    phrase_match = re.search(r"Recovery phrase:\s*([a-z ]+)", s1.stdout)
    assert ct_match and phrase_match
    phrase = phrase_match.group(1).strip()
    assert len(phrase.split()) == 12
    assert (vault_dir / "cipherion_cli.db").exists()

    # Session 2: Open vault, decrypt (triggers rotation), encrypt ChaCha20Poly1305, create v2,
    # switch to cipherion_cli, try bad delete confirm, delete record 1, delete all, EOF exit
    old_ct = ct_match.group(1)
    s2 = subprocess.run(
        [sys.executable, "-m", "cipherion_cli"],
        input=(
            f"1\ncipherion_cli\n"
            f"2\n{phrase}\n"
            f"3\n1\n"
            f"1\nsecond-secret\n2\n"
            f"6\nsecond_vault\n"
            f"5\ncipherion_cli\n"
            f"4\n1\n1\nwrong\n"
            f"4\n1\n1\nDELETE 1\n"
            f"4\n3\nDELETE ALL\n"
        ),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=_env(vault_dir),
        check=True,
    )
    assert f"Decrypted text: {secret}" in s2.stdout
    assert "Key rotation was successful!" in s2.stdout
    # Rotated ciphertext prefix must differ from original ciphertext prefix
    assert old_ct[:17] not in s2.stdout
    assert "Algorithm: ChaCha20Poly1305" in s2.stdout
    assert "Vault 'second_vault' created!" in s2.stdout
    assert "Confirmation did not match exactly. Delete cancelled." in s2.stdout
    assert "Deleted record ID 1." in s2.stdout
    assert "Deleted 2 vault(s) and all records." in s2.stdout
    assert list(vault_dir.glob("*.db")) == []
