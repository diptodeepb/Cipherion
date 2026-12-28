import os
import sys
from colorama import init, Fore, Style

init(autoreset=True)

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

utf8 = "utf" in (getattr(sys.stdout, "encoding", "") or "").lower()
nocolor = "NO_COLOR" in os.environ

colors = {
    '[INFO]': Style.BRIGHT + Fore.YELLOW,
    '[OK]': Style.BRIGHT + Fore.LIGHTGREEN_EX,
    '[SUCCESS]': Style.BRIGHT + Fore.LIGHTGREEN_EX,
    '[FAIL]': Style.BRIGHT + Fore.RED,
    '[INPUT]': Style.BRIGHT + Fore.CYAN,
}


def bar(w: int) -> str:
    return ("─" if utf8 else "-") * max(0, w)


def color(tag: str, msg: str, newline: bool = False) -> str:
    lead = tag if nocolor else colors.get(tag, Style.BRIGHT + Fore.WHITE) + tag + Style.RESET_ALL
    return f"\n{lead} {msg}" if newline else f"{lead} {msg}"
