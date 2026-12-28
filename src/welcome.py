import shutil
import pyfiglet
from colorama import Fore
from src.utils.color import bar

width = shutil.get_terminal_size(fallback=(80, 24)).columns
sep = bar(width)


def welcome() -> None:
    lines = pyfiglet.figlet_format(" ".join("CIPHERION")).splitlines()
    pad = max(0, (width - max(len(l) for l in lines)) // 2)
    art = "\n".join(l.rjust(len(l) + pad) for l in lines)
    print("\n" + Fore.LIGHTBLUE_EX + art)
    print(sep)
    print("Welcome to Cipherion!".center(width))
    print("A robust tool for encrypting and securely storing sensitive information.".center(width))
    print(sep)
    print("Developed by @diptodeepb".center(width))
