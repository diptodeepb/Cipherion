import argparse
import hmac
import re
from collections.abc import Sequence
from typing import Optional
from cipherion_cli import __version__
from cipherion_cli.db import DBhandler, dbdir, safe
from cipherion_cli.process import ProcessHandler
from cipherion_cli.utils.color import color
from cipherion_cli.utils.mask import maskpass
from cipherion_cli.utils.table import algotab, browsetab, deltab, menutab, recstab, starttab, vaulttab
from cipherion_cli.welcome import sep, welcome

ID_RE = re.compile(r"^[1-9][0-9]*$")


def exact(got: str, want: str) -> bool:
    return hmac.compare_digest(got.encode("utf-8"), want.encode("utf-8"))


def showvaults(db: DBhandler) -> list[tuple[str, int, int]]:
    rows = db.listvaults()
    if rows:
        print(color('[INFO]', f"Available vaults: {', '.join(r[0] for r in rows)}", newline=True))
    return rows


def pickvault(db: DBhandler) -> bool:
    while True:
        rows = showvaults(db)
        if not rows:
            name = input(color('[INPUT]', "Create first vault [cipherion_cli]: ", newline=True))
            if db.connect("cipherion_cli" if name == "" else name, create=True, must_new=True):
                return True
            print(color('[FAIL]', "Please try again..."))
            continue

        print()
        starttab()
        pick = input(color('[INPUT]', "Enter choice (1, 2 or 3): ", newline=True))
        if exact(pick, "1"):
            if db.connect(input(color('[INPUT]', "Enter existing vault name: ", newline=True)), create=False):
                return True
        elif exact(pick, "2"):
            if db.connect(input(color('[INPUT]', "Enter new vault name: ", newline=True)), create=True, must_new=True):
                return True
        elif exact(pick, "3"):
            return False
        else:
            print(color('[FAIL]', "Invalid choice. Please try again...", newline=True))


def do_enc(db: DBhandler, ph: ProcessHandler) -> None:
    print()
    txt, key, word = "", b"", ""
    try:
        while True:
            txt = maskpass(color('[INPUT]', "Enter the text to encrypt (hidden, Esc to cancel): "))
            if txt.strip():
                break
            print(color('[INFO]', "Text cannot be empty or contain only whitespace(s)!", newline=True))
            print(color('[FAIL]', "Please try again...\n"))

        print(color('[INFO]', "Select an encryption algorithm:\n", newline=True))
        algotab()
        ac = input(color('[INPUT]', "Enter choice (0, 1 or 2): ", newline=True))
        if exact(ac, "0"):
            print(color('[INFO]', "Operation cancelled. Returning to menu.", newline=True))
            return
        if exact(ac, "1"):
            algo = 'AES'
        elif exact(ac, "2"):
            algo = 'ChaCha20Poly1305'
        else:
            print(color('[FAIL]', "Invalid algorithm choice. Please try again...", newline=True))
            return

        key, enc = ph.encrypt(txt, algo)
        word, rhash = ph.genphrase()
        blob, salt = ph.wrapkey(key, word, algo)
        rid = db.save(enc, blob, algo, rhash, salt)
        if not rid:
            print(color('[FAIL]', "Failed to save encrypted record.", newline=True))
            return

        print(color('[SUCCESS]', f"Encrypted text: {enc}", newline=True))
        print(color('[SUCCESS]', f"Algorithm: {algo}"))
        print(color('[SUCCESS]', f"Record ID: {rid}"))
        print(color('[INFO]', f"Recovery phrase: {word}", newline=True))
        print(color('[INFO]', "Please save this recovery phrase securely, as it won't be shown again!"))
    except ValueError as err:
        print(color('[FAIL]', str(err), newline=True))
    except Exception:
        print(color('[FAIL]', "Encryption failed due to an unexpected error.", newline=True))
    finally:
        txt, key, word = "", b"", ""


def do_dec(db: DBhandler, ph: ProcessHandler) -> None:
    print()
    word, key, nkey, out = "", b"", b"", ""
    try:
        word = maskpass(color('[INPUT]', "Enter the recovery phrase (hidden, Esc to cancel): "))
        if not ph.valid(word):
            print(color('[FAIL]', "Invalid recovery phrase. Please try again...", newline=True))
            return

        rid = db.getrid(ph.hashphrase(word))
        if not rid:
            print(color('[FAIL]', "Invalid recovery phrase. Please try again...", newline=True))
            return

        rec = db.get(rid)
        if not rec:
            print(color('[FAIL]', "Record not found!", newline=True))
            return

        ctext, blob, algo, salt = rec
        key = ph.unwrapkey(blob, word, salt, algo)
        out, nkey, nenc = ph.rotate(ctext, key, algo)
        nblob, nsalt = ph.wrapkey(nkey, word, algo)

        print(color('[SUCCESS]', f"Decrypted text: {out}", newline=True))
        print(color('[SUCCESS]', f"Algorithm: {algo}"))
        if db.update(rid, nenc, nblob, nsalt):
            print(color('[SUCCESS]', "Key rotation was successful!"))
    except ValueError as err:
        print(color('[FAIL]', str(err), newline=True))
    except Exception:
        print(color('[FAIL]', "Decryption failed due to an unexpected error.", newline=True))
    finally:
        word, key, nkey, out = "", b"", b"", ""


def do_browse(db: DBhandler) -> None:
    print(color('[INFO]', "Browse data:\n", newline=True))
    browsetab()
    sub = input(color('[INPUT]', "Enter choice (0, 1 or 2): ", newline=True))
    if exact(sub, "0"):
        return
    if exact(sub, "1"):
        rows = db.listrecs()
        if not rows:
            print(color('[INFO]', f"No records stored in vault '{db.dbname}'.", newline=True))
            return
        print(color('[INFO]', f"Records in vault '{db.dbname}' ({len(rows)} total):\n", newline=True))
        recstab(rows)
    elif exact(sub, "2"):
        rows = db.listvaults()
        dirp = dbdir().resolve()
        if not rows:
            print(color('[INFO]', f"No vaults found in {dirp}.", newline=True))
            return
        print(color('[INFO]', f"Vaults in {dirp}:\n", newline=True))
        vaulttab(rows, db.dbname)
    else:
        print(color('[FAIL]', "Invalid choice. Returning to menu.", newline=True))


def do_del(db: DBhandler) -> None:
    print(color('[INFO]', "Delete data:\n", newline=True))
    deltab()
    sub = input(color('[INPUT]', "Enter choice (0, 1, 2 or 3): ", newline=True))
    if exact(sub, "0"):
        return

    if exact(sub, "1"):
        rows = db.listrecs()
        if not rows:
            print(color('[INFO]', f"No records stored in vault '{db.dbname}'.", newline=True))
            return
        print()
        recstab(rows)
        raw = input(color('[INPUT]', "Enter record ID to delete: ", newline=True))
        if not ID_RE.fullmatch(raw):
            print(color('[FAIL]', "Invalid record ID.", newline=True))
            return
        rid = int(raw)
        if rid not in {r[0] for r in rows}:
            print(color('[FAIL]', f"No record found with ID {rid}.", newline=True))
            return
        want = f"DELETE {rid}"
        if exact(input(color('[INPUT]', f"Type '{want}' to confirm (exact match): ")), want):
            db.delrec(rid)
        else:
            print(color('[FAIL]', "Confirmation did not match exactly. Delete cancelled.", newline=True))

    elif exact(sub, "2"):
        rows = db.listvaults()
        if not rows:
            print(color('[INFO]', "No vaults found.", newline=True))
            return
        print()
        vaulttab(rows, db.dbname)
        name = input(color('[INPUT]', "Enter vault name to delete: ", newline=True))
        if name not in {r[0] for r in rows}:
            print(color('[FAIL]', f"Vault '{safe(name)}' not found.", newline=True))
            return
        if exact(input(color('[INPUT]', f"Type '{name}' to confirm deletion (exact match): ")), name):
            db.delvault(name)
        else:
            print(color('[FAIL]', "Confirmation did not match exactly. Delete cancelled.", newline=True))

    elif exact(sub, "3"):
        rows = db.listvaults()
        if not rows:
            print(color('[INFO]', "No vaults found.", newline=True))
            return
        print()
        vaulttab(rows, db.dbname)
        if exact(input(color('[INPUT]', "Type 'DELETE ALL' to wipe all vaults and records (exact match): ", newline=True)), "DELETE ALL"):
            print(color('[SUCCESS]', f"Deleted {db.delall()} vault(s) and all records.", newline=True))
        else:
            print(color('[FAIL]', "Confirmation did not match exactly. Delete cancelled.", newline=True))
    else:
        print(color('[FAIL]', "Invalid choice. Returning to menu.", newline=True))


def do_switch(db: DBhandler) -> None:
    if not showvaults(db):
        print(color('[INFO]', "No vaults available to switch to.", newline=True))
        return
    db.connect(input(color('[INPUT]', "Enter existing vault name: ", newline=True)), create=False)


def do_create(db: DBhandler) -> None:
    db.connect(input(color('[INPUT]', "Enter new vault name: ", newline=True)), create=True, must_new=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cipherion-cli",
        description="A robust CLI tool for encrypting and securely storing sensitive information using AES-256-GCM and ChaCha20-Poly1305 with local SQLite storage.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> None:
    build_parser().parse_args(argv)

    db = DBhandler()
    ph = ProcessHandler()
    acts = {
        "1": lambda: do_enc(db, ph),
        "2": lambda: do_dec(db, ph),
        "3": lambda: do_browse(db),
        "4": lambda: do_del(db),
        "5": lambda: do_switch(db),
        "6": lambda: do_create(db),
    }
    welcome()

    try:
        if not pickvault(db):
            print(color('[INFO]', "Process ended!\n", newline=True))
            return

        while True:
            print("\n\n" + sep + "\n")
            print(color('[INFO]', f"Current vault: {db.dbname} ({db.path})\n"))
            menutab()
            pick = input(color('[INPUT]', "Enter choice (1-7): ", newline=True))
            if exact(pick, "7"):
                print(color('[INFO]', "Process ended!\n", newline=True))
                break
            fn = acts.get(pick)
            if not fn:
                print(color('[FAIL]', "Invalid choice. Please try again...", newline=True))
                continue
            try:
                fn()
            except KeyboardInterrupt:
                print(color('[INFO]', "Operation cancelled. Returning to menu.", newline=True))
            if not db.con and not pickvault(db):
                print(color('[INFO]', "Process ended!\n", newline=True))
                break

    except (KeyboardInterrupt, EOFError):
        print(color('[INFO]', "Process interrupted. Exiting cleanly.\n", newline=True))
    finally:
        db.close()


if __name__ == "__main__":
    main()
