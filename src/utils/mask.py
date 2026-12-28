import sys
import readchar


def maskpass(prompt: str) -> str:
    print(prompt, end="", flush=True)
    if not sys.stdin.isatty():
        line = sys.stdin.readline()
        print()
        if not line:
            raise EOFError
        return line.rstrip("\r\n")
    pwd = ""
    try:
        while True:
            ch = readchar.readkey()
            if ch in ("\r", "\n", readchar.key.ENTER):
                print()
                return pwd
            if ch in ("\x03", readchar.key.CTRL_C, readchar.key.ESC):
                print()
                raise KeyboardInterrupt
            if ch in ("\x04", "\x1a", readchar.key.CTRL_D):
                print()
                raise EOFError
            if ch in ("\x7f", "\b", readchar.key.BACKSPACE) and pwd:
                pwd = pwd[:-1]
                sys.stdout.write("\b \b")
                sys.stdout.flush()
            elif len(ch) == 1 and ch.isprintable():
                pwd += ch
                sys.stdout.write("*")
                sys.stdout.flush()
    finally:
        pwd = ""
