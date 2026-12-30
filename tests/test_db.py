import os
import stat
from pathlib import Path
import pytest

from cipherion_cli.db import DBhandler, dbdir, safe


@pytest.fixture
def vault_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    target = tmp_path / "vaults"
    monkeypatch.setenv("CIPHERION_CLI_DIR", str(target))
    return target


def test_dbdir_respects_env(vault_dir: Path) -> None:
    assert dbdir() == vault_dir


def test_safe_sanitizes_control_characters() -> None:
    assert safe("ok_123") == "ok_123"
    assert safe("a\x1b[31mb\nc\x00") == "a?[31mb?c?"


@pytest.mark.parametrize("bad_name", ["", "../escape", "bad-name", "has space", "a/b", "a" * 65])
def test_connect_rejects_invalid_vault_names(vault_dir: Path, bad_name: str) -> None:
    db = DBhandler()
    assert not db.connect(bad_name, create=True, must_new=True)
    assert db.con is None


def test_connect_lifecycle_and_permissions(vault_dir: Path) -> None:
    db = DBhandler()
    assert not db.connect("missing", create=False)
    assert db.connect("primary_1", create=True, must_new=True)
    assert db.dbname == "primary_1"
    assert db.path == (vault_dir / "primary_1.db").resolve()
    assert db.path.exists()

    if os.name == "posix":
        assert stat.S_IMODE(vault_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(db.path.stat().st_mode) == 0o600

    # must_new rejects existing vault
    assert not db.connect("primary_1", create=True, must_new=True)
    # opening existing succeeds
    assert db.connect("primary_1", create=False)
    db.close()
    assert db.con is None


def test_crud_and_cascade_delete(vault_dir: Path) -> None:
    db = DBhandler()
    assert db.connect("test_vault", create=True, must_new=True)

    rid = db.save("enc1", b"k1", "AES", b"h1" * 16, b"s1" * 8)
    assert rid == 1
    assert db.getrid(b"h1" * 16) == 1
    assert db.getrid(b"h2" * 16) is None
    assert db.get(rid) == ("enc1", b"k1", "AES", b"s1" * 8)

    assert db.update(rid, "enc2", b"k2", b"s2" * 8)
    assert db.get(rid) == ("enc2", b"k2", "AES", b"s2" * 8)
    assert not db.update(999, "x", b"k", b"s")

    # long ciphertext truncated in listing
    rid2 = db.save("A" * 40, b"k3", "ChaCha20Poly1305", b"h3" * 16, b"s3" * 8)
    assert rid2 == 2
    recs = db.listrecs()
    assert recs == [(1, "AES", "enc2"), (2, "ChaCha20Poly1305", "A" * 17 + "...")]

    vaults = db.listvaults()
    assert len(vaults) == 1
    assert vaults[0][0] == "test_vault"
    assert vaults[0][1] == 2

    # delete record cascades to algo and validate
    assert db.delrec(rid)
    assert not db.delrec(rid)
    assert db.get(rid) is None
    assert db.getrid(b"h1" * 16) is None
    assert db.con.execute("SELECT COUNT(*) FROM algo WHERE id = ?", (rid,)).fetchone()[0] == 0
    assert db.con.execute("SELECT COUNT(*) FROM validate WHERE id = ?", (rid,)).fetchone()[0] == 0

    db.close()


def test_delvault_and_delall(vault_dir: Path) -> None:
    db = DBhandler()
    assert db.connect("v1", create=True, must_new=True)
    assert db.connect("v2", create=True, must_new=True)
    assert db.connect("v3", create=True, must_new=True)

    assert db.delvault("v3")
    assert db.con is None
    assert not db.delvault("v3")
    assert [v[0] for v in db.listvaults()] == ["v1", "v2"]

    assert db.delall() == 2
    assert db.listvaults() == []


def test_check_raises_when_disconnected() -> None:
    db = DBhandler()
    with pytest.raises(RuntimeError, match="not connected"):
        db.check()
