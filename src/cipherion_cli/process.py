import base64 as b64
import hashlib
import secrets
import mnemonic
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cipherion_cli.utils.color import color

AEAD = ('AES', 'ChaCha20Poly1305')
SALT_LEN, NONCE_LEN, TAG_LEN = 16, 12, 16


class ProcessHandler:
    def __init__(self):
        self.mnem = mnemonic.Mnemonic("english")

    def norm(self, word: str) -> str:
        return " ".join(word.strip().lower().split())

    def valid(self, word: str) -> bool:
        return self.mnem.check(self.norm(word))

    def genphrase(self) -> tuple[str, bytes]:
        word = self.mnem.generate(strength=128)
        return word, self.hashphrase(word)

    def hashphrase(self, word: str) -> bytes:
        return hashlib.sha256(b"cipherion-cli:" + self.norm(word).encode("utf-8")).digest()

    def _kek(self, word: str, salt: bytes) -> bytes:
        return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(self.norm(word).encode("utf-8"))

    def _aead(self, key: bytes, algo: str):
        return AESGCM(key) if algo == 'AES' else ChaCha20Poly1305(key)

    def wrapkey(self, key: bytes, word: str, algo: str = 'AES') -> tuple[bytes, bytes]:
        if algo not in AEAD:
            raise ValueError(f"Unsupported algorithm: {algo}")
        salt, nonce = secrets.token_bytes(SALT_LEN), secrets.token_bytes(NONCE_LEN)
        enc = AESGCM(self._kek(word, salt)).encrypt(nonce, key, f"wrap:{algo}".encode("utf-8"))
        return nonce + enc, salt

    def unwrapkey(self, blob: bytes, word: str, salt: bytes, algo: str = 'AES') -> bytes:
        if algo not in AEAD:
            raise ValueError(f"Unsupported algorithm: {algo}")
        blob, salt = bytes(blob), bytes(salt)
        if len(salt) != SALT_LEN or len(blob) < NONCE_LEN + TAG_LEN:
            raise ValueError("Invalid key metadata!")
        try:
            kek = self._kek(word, salt)
            return AESGCM(kek).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], f"wrap:{algo}".encode("utf-8"))
        except Exception:
            raise ValueError("Invalid recovery phrase or corrupted key!")

    def encrypt(self, txt: str, algo: str = 'AES', quiet: bool = False) -> tuple[bytes, str]:
        if not quiet:
            print(color('[INFO]', "Initiating encryption...", newline=True))
        if algo not in AEAD:
            raise ValueError(f"Unsupported algorithm: {algo}")
        key, nonce = secrets.token_bytes(32), secrets.token_bytes(NONCE_LEN)
        enc = self._aead(key, algo).encrypt(nonce, txt.encode("utf-8"), algo.encode("utf-8"))
        return key, b64.b64encode(nonce + enc).decode("utf-8")

    def decrypt(self, ctext: str, key: bytes, algo: str = 'AES', quiet: bool = False) -> str:
        if not quiet:
            print(color('[INFO]', "Initiating decryption...", newline=True))
        if algo not in AEAD:
            raise ValueError(f"Unsupported algorithm: {algo}")
        try:
            raw = b64.b64decode(ctext, validate=True)
        except Exception:
            raise ValueError("Decryption failed or data is corrupted!")
        if len(raw) < NONCE_LEN + TAG_LEN:
            raise ValueError("Decryption failed or data is corrupted!")
        try:
            return self._aead(bytes(key), algo).decrypt(raw[:NONCE_LEN], raw[NONCE_LEN:], algo.encode("utf-8")).decode("utf-8")
        except Exception:
            raise ValueError("Decryption failed or the data has been tampered with!")

    def rotate(self, ctext: str, key: bytes, algo: str = 'AES') -> tuple[str, bytes, str]:
        plain = self.decrypt(ctext, key, algo, quiet=True)
        nkey, nenc = self.encrypt(plain, algo, quiet=True)
        return plain, nkey, nenc
