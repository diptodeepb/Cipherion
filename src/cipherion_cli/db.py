import hmac
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Optional
from cipherion_cli.utils.color import color

NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")


def dbdir() -> Path:
    env = os.getenv("CIPHERION_CLI_DIR")
    if env:
        return Path(env).expanduser()
    if os.name == "nt":
        base = Path(os.getenv("APPDATA", Path.home() / "AppData" / "Roaming"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.getenv("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "cipherion-cli"


def safe(text: str) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in text)


def _rmfiles(path: Path, dirp: Path) -> None:
    for suf in ("", "-wal", "-shm"):
        p = Path(f"{path}{suf}").resolve()
        if p.parent == dirp and p.exists():
            p.unlink()


class DBhandler:
    dbname: Optional[str] = None
    path: Optional[Path] = None
    con: Optional[sqlite3.Connection] = None

    def _vpath(self, name: str) -> Optional[tuple[Path, Path]]:
        if not NAME_RE.fullmatch(name):
            return None
        dirp = dbdir().resolve()
        path = (dirp / f"{name}.db").resolve()
        return (dirp, path) if path.parent == dirp else None

    def connect(self, name: str = "cipherion_cli", create: bool = True, must_new: bool = False) -> bool:
        vp = self._vpath(name)
        if not vp:
            print(color('[FAIL]', "Invalid vault name. Use letters, numbers, and underscores only (1-64 chars).", newline=True))
            return False

        dirp, path = vp
        con: Optional[sqlite3.Connection] = None
        made = False
        try:
            dirp.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(dirp, 0o700)

            had = path.exists()
            if must_new and had:
                print(color('[FAIL]', f"Vault '{name}' already exists.", newline=True))
                return False
            if not had and not create:
                print(color('[FAIL]', f"Vault '{name}' does not exist. Use Create Vault to make a new one.", newline=True))
                return False
            if not had:
                # Atomic create prevents TOCTOU race and sets 0600 immediately
                os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
                made = True

            con = sqlite3.connect(path, timeout=10)
            con.execute("PRAGMA foreign_keys = ON")
            con.execute("PRAGMA journal_mode = WAL")
            # Zero out overwritten/deleted key material on disk
            con.execute("PRAGMA secure_delete = ON")
            self._setup(con)
            if os.name == "posix":
                os.chmod(path, 0o600)

            old = self.con
            self.dbname, self.path, self.con = name, path, con
            if old and old is not con:
                try:
                    old.close()
                except sqlite3.Error:
                    pass

            if made:
                print(color('[SUCCESS]', f"Vault '{name}' created!", newline=True))
                print(color('[SUCCESS]', f"Connected to vault '{name}' ({path})."))
            else:
                print(color('[INFO]', f"Opened vault '{name}' ({path})."))
            return True

        except FileExistsError:
            print(color('[FAIL]', f"Vault '{name}' already exists.", newline=True))
            return False
        except BaseException as err:
            if con:
                con.close()
            if made and path.exists():
                try:
                    _rmfiles(path, dirp)
                except OSError:
                    pass
            if isinstance(err, KeyboardInterrupt):
                raise
            if not isinstance(err, (sqlite3.Error, OSError)):
                raise
            print(color('[FAIL]', "Failed to open local vault database.", newline=True))
            return False

    def _setup(self, con: sqlite3.Connection) -> None:
        with con:
            con.execute("CREATE TABLE IF NOT EXISTS data (id INTEGER PRIMARY KEY AUTOINCREMENT, ctext TEXT NOT NULL, key BLOB NOT NULL, salt BLOB NOT NULL)")
            con.execute("CREATE TABLE IF NOT EXISTS algo (id INTEGER PRIMARY KEY, algorithm TEXT NOT NULL, FOREIGN KEY (id) REFERENCES data(id) ON DELETE CASCADE)")
            con.execute("CREATE TABLE IF NOT EXISTS validate (id INTEGER PRIMARY KEY, hash BLOB NOT NULL, FOREIGN KEY (id) REFERENCES data(id) ON DELETE CASCADE)")

    def save(self, enc: str, key: bytes, algo: str, rhash: bytes, salt: bytes) -> Optional[int]:
        try:
            con = self.check()
            with con:
                rid = con.execute("INSERT INTO data (ctext, key, salt) VALUES (?, ?, ?)", (enc, key, salt)).lastrowid
                if not rid:
                    raise sqlite3.Error("No row ID")
                con.execute("INSERT INTO algo (id, algorithm) VALUES (?, ?)", (rid, algo))
                con.execute("INSERT INTO validate (id, hash) VALUES (?, ?)", (rid, rhash))
            return int(rid)
        except sqlite3.Error:
            print(color('[FAIL]', "An error occurred while saving data.", newline=True))
            return None

    def getrid(self, rhash: bytes) -> Optional[int]:
        try:
            res = self.check().execute("SELECT id, hash FROM validate WHERE hash = ?", (rhash,)).fetchone()
            return int(res[0]) if res and hmac.compare_digest(bytes(res[1]), rhash) else None
        except sqlite3.Error:
            print(color('[FAIL]', "An error occurred while validating recovery phrase.", newline=True))
            return None

    def get(self, rid: int) -> Optional[tuple[str, bytes, str, bytes]]:
        try:
            res = self.check().execute(
                "SELECT d.ctext, d.key, a.algorithm, d.salt FROM data d JOIN algo a ON d.id = a.id WHERE d.id = ?",
                (rid,),
            ).fetchone()
            if not res:
                return None
            return str(res[0]), bytes(res[1]), str(res[2]), bytes(res[3])
        except sqlite3.Error:
            print(color('[FAIL]', "An error occurred while retrieving data.", newline=True))
            return None

    def update(self, rid: int, enc: str, key: bytes, salt: bytes) -> bool:
        try:
            con = self.check()
            with con:
                cur = con.execute("UPDATE data SET ctext = ?, key = ?, salt = ? WHERE id = ?", (enc, key, salt, rid))
                if cur.rowcount == 0:
                    print(color('[FAIL]', "No record found with the provided ID. Update failed.", newline=True))
                    return False
            print(color('[INFO]', f"Initiating key rotation with record ID {rid}...", newline=True))
            print(color('[SUCCESS]', f"Record ID {rid} updated successfully!", newline=True))
            return True
        except sqlite3.Error:
            print(color('[FAIL]', "An error occurred while updating data.", newline=True))
            return False

    def listrecs(self) -> list[tuple[int, str, str]]:
        try:
            rows = self.check().execute(
                "SELECT d.id, a.algorithm, d.ctext FROM data d JOIN algo a ON d.id = a.id ORDER BY d.id ASC"
            ).fetchall()
            out = []
            for rid, algo, ct in rows:
                txt = safe(str(ct))
                prev = txt if len(txt) <= 20 else txt[:17] + "..."
                out.append((int(rid), safe(str(algo)), prev))
            return out
        except sqlite3.Error:
            print(color('[FAIL]', "An error occurred while listing records.", newline=True))
            return []

    def listvaults(self) -> list[tuple[str, int, int]]:
        dirp = dbdir().resolve()
        if not dirp.exists():
            return []
        out = []
        for p in sorted(dirp.glob("*.db")):
            if not NAME_RE.fullmatch(p.stem):
                continue
            c: Optional[sqlite3.Connection] = None
            try:
                c = sqlite3.connect(f"{p.as_uri()}?mode=ro", uri=True, timeout=2)
                row = c.execute("SELECT COUNT(*) FROM data").fetchone()
                cnt = int(row[0]) if row else 0
            except sqlite3.Error:
                cnt = -1
            finally:
                if c:
                    c.close()
            out.append((p.stem, cnt, p.stat().st_size))
        return out

    def delrec(self, rid: int) -> bool:
        try:
            with self.check() as con:
                cur = con.execute("DELETE FROM data WHERE id = ?", (rid,))
            if cur.rowcount == 0:
                print(color('[FAIL]', f"No record found with ID {rid}.", newline=True))
                return False
            print(color('[SUCCESS]', f"Deleted record ID {rid}.", newline=True))
            return True
        except sqlite3.Error:
            print(color('[FAIL]', "An error occurred while deleting record.", newline=True))
            return False

    def delvault(self, name: str) -> bool:
        vp = self._vpath(name)
        if not vp:
            print(color('[FAIL]', "Invalid vault name.", newline=True))
            return False
        dirp, path = vp
        if not path.exists():
            print(color('[FAIL]', f"Vault '{name}' not found.", newline=True))
            return False
        if self.path and self.path.resolve() == path:
            self.close()
        try:
            _rmfiles(path, dirp)
            print(color('[SUCCESS]', f"Deleted vault '{name}'.", newline=True))
            return True
        except OSError:
            print(color('[FAIL]', f"Failed to delete vault '{name}'.", newline=True))
            return False

    def delall(self) -> int:
        dirp = dbdir().resolve()
        self.close()
        if not dirp.exists():
            return 0
        cnt = 0
        try:
            for p in sorted(dirp.glob("*.db")):
                if NAME_RE.fullmatch(p.stem):
                    _rmfiles(p, dirp)
                    cnt += 1
        except OSError:
            print(color('[FAIL]', "Failed to delete some vault files.", newline=True))
        return cnt

    def check(self) -> sqlite3.Connection:
        if not self.con:
            raise RuntimeError("Database is not connected!")
        return self.con

    def close(self) -> None:
        if self.con:
            try:
                self.con.close()
            except sqlite3.Error:
                pass
        self.con = self.dbname = self.path = None
