import base64
import hashlib
import pytest

from cipherion_cli.process import AEAD, NONCE_LEN, SALT_LEN, ProcessHandler


@pytest.fixture
def ph() -> ProcessHandler:
    return ProcessHandler()


@pytest.mark.parametrize("algo", AEAD)
@pytest.mark.parametrize(
    "plaintext",
    [
        "hello world",
        "multi\nline\tsecret!",
        "unicode 🔐 café 日本語",
        "x" * 2048,
    ],
)
def test_encrypt_decrypt_roundtrip(ph: ProcessHandler, algo: str, plaintext: str) -> None:
    key, ctext = ph.encrypt(plaintext, algo, quiet=True)
    assert len(key) == 32
    assert ph.decrypt(ctext, key, algo, quiet=True) == plaintext


def test_encrypt_uses_fresh_key_and_nonce(ph: ProcessHandler) -> None:
    k1, c1 = ph.encrypt("same", "AES", quiet=True)
    k2, c2 = ph.encrypt("same", "AES", quiet=True)
    assert k1 != k2
    assert c1 != c2


def test_aad_binds_ciphertext_to_algorithm(ph: ProcessHandler) -> None:
    key, ctext = ph.encrypt("secret", "AES", quiet=True)
    with pytest.raises(ValueError, match="tampered"):
        ph.decrypt(ctext, key, "ChaCha20Poly1305", quiet=True)


def test_decrypt_rejects_tampered_corrupted_and_short(ph: ProcessHandler) -> None:
    key, ctext = ph.encrypt("secret", "AES", quiet=True)
    raw = bytearray(base64.b64decode(ctext))
    raw[-1] ^= 0xFF
    tampered = base64.b64encode(raw).decode("utf-8")

    with pytest.raises(ValueError, match="tampered"):
        ph.decrypt(tampered, key, "AES", quiet=True)

    with pytest.raises(ValueError, match="corrupted"):
        ph.decrypt("not-valid-base64!!!", key, "AES", quiet=True)

    short = base64.b64encode(b"tiny").decode("utf-8")
    with pytest.raises(ValueError, match="corrupted"):
        ph.decrypt(short, key, "AES", quiet=True)


def test_unsupported_algorithm_rejected(ph: ProcessHandler) -> None:
    with pytest.raises(ValueError, match="Unsupported algorithm"):
        ph.encrypt("secret", "DES", quiet=True)
    with pytest.raises(ValueError, match="Unsupported algorithm"):
        ph.decrypt("AAAA", b"\x00" * 32, "DES", quiet=True)
    with pytest.raises(ValueError, match="Unsupported algorithm"):
        ph.wrapkey(b"\x00" * 32, "word", "DES")
    with pytest.raises(ValueError, match="Unsupported algorithm"):
        ph.unwrapkey(b"\x00" * 40, "word", b"\x00" * SALT_LEN, "DES")


def test_phrase_generation_normalization_and_domain_hash(ph: ProcessHandler) -> None:
    phrase, digest = ph.genphrase()
    assert len(phrase.split()) == 12
    assert ph.valid(phrase)
    assert ph.valid("  " + phrase.upper().replace(" ", "   ") + "\n")
    assert not ph.valid("not a valid bip39 recovery phrase at all")

    expected = hashlib.sha256(b"cipherion-cli:" + phrase.encode("utf-8")).digest()
    assert digest == expected
    assert ph.hashphrase("  " + phrase.upper() + "  ") == expected


@pytest.mark.parametrize("algo", AEAD)
def test_wrap_unwrap_key_roundtrip_and_failures(ph: ProcessHandler, algo: str) -> None:
    data_key = b"\x42" * 32
    phrase, _ = ph.genphrase()
    other_phrase, _ = ph.genphrase()
    while other_phrase == phrase:
        other_phrase, _ = ph.genphrase()

    blob, salt = ph.wrapkey(data_key, phrase, algo)
    assert len(salt) == SALT_LEN
    assert len(blob) >= NONCE_LEN + 32 + 16
    assert ph.unwrapkey(blob, phrase.upper(), salt, algo) == data_key

    with pytest.raises(ValueError, match="Invalid recovery phrase"):
        ph.unwrapkey(blob, other_phrase, salt, algo)

    wrong_algo = "ChaCha20Poly1305" if algo == "AES" else "AES"
    with pytest.raises(ValueError, match="Invalid recovery phrase"):
        ph.unwrapkey(blob, phrase, salt, wrong_algo)

    with pytest.raises(ValueError, match="Invalid key metadata"):
        ph.unwrapkey(blob, phrase, b"short", algo)

    with pytest.raises(ValueError, match="Invalid key metadata"):
        ph.unwrapkey(b"short", phrase, salt, algo)


@pytest.mark.parametrize("algo", AEAD)
def test_rotate_changes_key_and_ciphertext(ph: ProcessHandler, algo: str) -> None:
    old_key, old_ctext = ph.encrypt("rotate me", algo, quiet=True)
    plain, new_key, new_ctext = ph.rotate(old_ctext, old_key, algo)

    assert plain == "rotate me"
    assert new_key != old_key
    assert new_ctext != old_ctext
    assert ph.decrypt(new_ctext, new_key, algo, quiet=True) == "rotate me"
