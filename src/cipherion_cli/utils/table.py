from typing import Optional
from prettytable import PrettyTable, TableStyle
from cipherion_cli.utils.color import utf8


def show(cols: list[str], rows: list[list], aligns: Optional[list[str]] = None) -> None:
    tab = PrettyTable()
    tab.set_style(TableStyle.SINGLE_BORDER if utf8 else TableStyle.DEFAULT)
    tab.padding_width = 1
    tab.field_names = cols
    for col, al in zip(cols, aligns or []):
        tab.align[col] = al
    tab.add_rows(rows)
    print(tab)


def fmtsize(num: int) -> str:
    return f"{num} B" if num < 1024 else f"{num / 1024:.1f} KB"


def starttab() -> None:
    show(["Choice", "Action"], [["1", "Open Vault"], ["2", "Create Vault"], ["3", "Exit"]], ["c", "l"])


def menutab() -> None:
    show(["Choice", "Action"], [
        ["1", "Encrypt Data"],
        ["2", "Decrypt Data"],
        ["3", "Browse Data"],
        ["4", "Delete Data"],
        ["5", "Switch Vault"],
        ["6", "Create Vault"],
        ["7", "Exit"],
    ], ["c", "l"])


def browsetab() -> None:
    show(["Choice", "View"], [["1", "Records"], ["2", "Vaults"], ["0", "Back"]], ["c", "l"])


def deltab() -> None:
    show(["Choice", "Action"], [
        ["1", "Delete Record"],
        ["2", "Delete Vault"],
        ["3", "Delete All Data"],
        ["0", "Back"],
    ], ["c", "l"])


def algotab() -> None:
    show(["Choice", "Algorithm", "Security"], [
        ["1", "AES", "AES-256-GCM (Strong)"],
        ["2", "ChaCha20Poly1305", "Strong"],
        ["0", "Back", ""],
    ], ["c", "l", "l"])


def recstab(rows: list[tuple[int, str, str]]) -> None:
    show(["ID", "Algorithm", "Ciphertext"], [list(r) for r in rows], ["r", "l", "l"])


def vaulttab(rows: list[tuple[str, int, int]], cur: Optional[str]) -> None:
    data = [[n, str(c) if c >= 0 else "?", fmtsize(s), "Active" if n == cur else ""] for n, c, s in rows]
    show(["Vault", "Records", "Size", "Status"], data, ["l", "r", "r", "c"])
