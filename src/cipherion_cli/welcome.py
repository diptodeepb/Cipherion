import shutil
import textwrap
import pyfiglet
from colorama import Fore
from cipherion_cli.utils.color import bar

width = shutil.get_terminal_size(fallback=(80, 24)).columns
sep = bar(width)
desc = "A robust CLI tool for encrypting and securely storing sensitive information using AES-256-GCM and ChaCha20-Poly1305 with local SQLite storage."


def welcome() -> None:
    lines = pyfiglet.figlet_format("CIPHERION-CLI", width=width).splitlines()
    pad = max(0, (width - max(len(l) for l in lines)) // 2)
    art = "\n".join(l.rjust(len(l) + pad) for l in lines)
    print("\n" + Fore.LIGHTBLUE_EX + art)
    print(sep)
    print("Welcome to cipherion-cli!".center(width))
    for line in textwrap.wrap(desc, width=max(1, width)):
        print(line.center(width))
    print(sep)
    print("Developed by @diptodeepb".center(width))
