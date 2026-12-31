# cipherion-cli

## Notice ❗
The name "cipherion-cli" is associated exclusively with this project. Unauthorized use or replication of the name "cipherion-cli" for similar purposes is discouraged. If you wish to use the name or reference this project, please contact the author for permission.

## Table of Contents 📌
- [Overview 🔍](#overview-)
- [Features ✨](#features-)
- [Installation ⚙️](#installation-️)
  - [Requirements](#requirements)
  - [Compatibility](#compatibility)
- [Usage ✅](#usage-)
  - [Install from PyPI (recommended)](#install-from-pypi-recommended)
  - [Project setup (from source)](#project-setup-from-source)
  - [Launching the application](#launching-the-application)
- [How it works ❓](#how-it-works-)
- [Security Notes 🔒](#security-notes-)
- [Contributing 🤝](#contributing-)
- [Disclaimer ⚠️](#disclaimer-️)
- [License ℹ️](#license-ℹ️)

## Overview 🔍
**cipherion-cli**: A robust CLI tool for encrypting and securely storing sensitive information using [AES-256-GCM](https://www.nist.gov/publications/advanced-encryption-standard-aes) and [ChaCha20-Poly1305](https://datatracker.ietf.org/doc/rfc8439/) with local [SQLite](https://www.sqlite.org/) storage.

## Features ✨
- **Authenticated Encryption**: Choose between [AES](https://www.nist.gov/publications/advanced-encryption-standard-aes) (AES-256-GCM) and [ChaCha20Poly1305](https://datatracker.ietf.org/doc/rfc8439/), with associated authenticated data (AAD) binding each ciphertext to its algorithm.
- **Wrapped Keys**: Data keys are never stored in plaintext. Each key is wrapped with AES-256-GCM using a key derived from the recovery phrase via `Scrypt` and a random per-record salt.
- **Recovery Phrase**: Generates a unique 12-word BIP-39 recovery phrase with every encryption. Only a domain-separated SHA-256 lookup hash is stored in the vault.
- **Automatic Key Rotation**: Re-encrypts the corresponding record with a fresh key, nonce, and salt every time it is decrypted.
- **Multi-Vault SQLite Storage**: Create, open, browse, switch, and delete isolated `.db` vaults stored via Python's built-in `sqlite3` with foreign keys, WAL mode, `secure_delete = ON`, and strict file permissions (`0700`/`0600` on Linux and macOS).
- **Safe Destructive Actions**: Deleting a record, a vault, or all data requires an exact, case-sensitive confirmation with no extra whitespace.
- **Secure Input Masking & Clean Cancel**: Secret text and recovery phrases are masked during input. Press `Esc` in hidden prompts or `Ctrl+C` during any operation to cancel and return to the menu.
- **User-Friendly Command-Line Interface**: Clean tables, bold colored status tags, consistent spacing, and a cross-OS `start.py` launcher.

## Installation ⚙️
### Requirements
- Download [Python](https://www.python.org/downloads/) 3.12 or newer (tested up to Python 3.15).
- Download [Visual Studio Code](https://code.visualstudio.com/download) or any text editor/IDE (optional).

### Compatibility
- Compatible with [Python](https://www.python.org/downloads/) 3.12+ and works across **Linux**, **macOS**, and **Windows**.

### Project Structure
```text
cipherion-cli/
├── .github/
│   └── workflows/
│       ├── ci.yml
│       └── publish.yml
├── docs/
│   ├── CODE_OF_CONDUCT.md
│   └── CONTRIBUTING.md
├── src/
│   └── cipherion_cli/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── db.py
│       ├── process.py
│       ├── welcome.py
│       └── utils/
│           ├── __init__.py
│           ├── color.py
│           ├── mask.py
│           └── table.py
├── tests/
├── LICENSE
├── main.py
├── pyproject.toml
├── README.md
├── requirements.txt
└── start.py
```

## Usage ✅
### Install from PyPI (recommended)
```bash
pip install cipherion-cli
```
Or install in an isolated environment with [pipx](https://pipx.pypa.io/) or [uv](https://docs.astral.sh/uv/):
```bash
pipx install cipherion-cli
# or
uv tool install cipherion-cli
```

### Project setup (from source)
1. Click `Star` to support development.
2. **Clone the repository** (or download it as a ZIP from the `Code` button):
   ```bash
   git clone https://github.com/diptodeepb/cipherion-cli.git
   cd cipherion-cli
   ```
3. **Quick start with `start.py` (recommended for source checkout)**:
   - `start.py` checks your Python version and project files, creates or validates `.venv` (including `sqlite3` and `pip`), installs or verifies `requirements.txt` (running `pip check` after installs), and compile-checks `main.py` and `src/cipherion_cli/` before launching.
   - **Linux / macOS**:
     ```bash
     python3 start.py
     ```
   - **Windows**:
     ```powershell
     py start.py
     ```
   - Useful flags:
     ```bash
     python3 start.py --check       # Run checks only without starting the app
     python3 start.py --reinstall   # Force reinstall of requirements.txt
     ```
   - Set `NO_COLOR=1` to disable colored terminal output.

4. **Manual editable install (optional)**:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate      # Windows: .venv\Scripts\activate
   pip install -e ".[dev]"
   ```

### Launching the application
If installed from PyPI or via editable install, run:
```bash
cipherion-cli
```
You can also run it as a module or from the repository wrapper:
```bash
python -m cipherion_cli
python main.py
```
Helpful flags:
```bash
cipherion-cli --help
cipherion-cli --version
```

On first launch, you are asked to create a vault (defaults to `cipherion_cli` if you press Enter). On later launches, you can **Open Vault**, **Create Vault**, or **Exit**.

From the main menu:
1. **Encrypt Data**: Enter your secret (hidden), choose `AES` or `ChaCha20Poly1305`, and save the 12-word recovery phrase shown once.
2. **Decrypt Data**: Enter your recovery phrase (hidden) to reveal the secret and automatically rotate the record's key and salt.
3. **Browse Data**: View **Records** (`ID`, `Algorithm`, truncated `Ciphertext`) or **Vaults** (name, record count, size, active status).
4. **Delete Data**:
   - **Delete Record**: Confirm by typing exact `DELETE <id>`.
   - **Delete Vault**: Confirm by typing the exact vault name.
   - **Delete All Data**: Confirm by typing exact `DELETE ALL`.
5. **Switch Vault**: Switch to an existing vault. Entering a name that does not exist will not create one.
6. **Create Vault**: Create and open a new vault. Fails if the vault name already exists.
7. **Exit**: Close the active vault and quit.

The algorithm, browse, and delete submenus each include `0` (`Back`) to return to the main menu. Pressing `Ctrl+C` inside an action cancels only that action; pressing `Ctrl+C` on the main menu exits cleanly.

### Storage Locations
Vault files (`<name>.db`) are stored outside the repository in your OS user data folder:
- **Linux**: `~/.local/share/cipherion-cli/` (or `$XDG_DATA_HOME/cipherion-cli/`)
- **macOS**: `~/Library/Application Support/cipherion-cli/`
- **Windows**: `%APPDATA%\cipherion-cli\`

Override the directory with `CIPHERION_CLI_DIR`:
```bash
CIPHERION_CLI_DIR=/path/to/vaults cipherion-cli
```

Vault names may only contain ASCII letters, digits, and underscores (1 to 64 characters).

## How it works ❓
1. **Opening a vault**: Creates or opens a local SQLite database with foreign keys, WAL mode, and `secure_delete` enabled. New vault files are created atomically with `0600` permissions on Linux and macOS.
2. **Encrypting data**: Generates a random 256-bit data key and 12-byte nonce, encrypts the UTF-8 plaintext with AES-256-GCM or ChaCha20Poly1305 (using the algorithm name as AAD), and generates a 12-word BIP-39 recovery phrase.
3. **Wrapping and storing**: Generates a random 16-byte salt, derives a 256-bit key-encryption key using `Scrypt` (`n=2^15, r=8, p=1`), wraps the data key with AES-256-GCM (AAD: `wrap:<algo>`), and saves the ciphertext, wrapped key, salt, algorithm, and domain-separated SHA-256 phrase hash in one SQLite transaction.
4. **Decrypting and rotating**: Normalizes and validates the BIP-39 phrase, looks up the phrase hash in SQLite (double-checked with `hmac.compare_digest`), derives the wrapping key, unwraps the data key, decrypts the record, and writes back a freshly encrypted ciphertext with a new data key, nonce, and salt.

## Security Notes 🔒
- Losing a record's 12-word recovery phrase means that record cannot be decrypted.
- Browse views only show metadata and a short ciphertext prefix, never plaintext secrets, keys, or hashes.
- `PRAGMA secure_delete = ON` zeroes overwritten and deleted pages inside SQLite database files, though WAL frames, filesystem wear leveling, and backups can still retain older copies until checkpointed or overwritten.
- Non-printable and terminal control characters are sanitized before printing stored values.
- Delete confirmations use constant-time exact byte matching (`hmac.compare_digest`) with no whitespace trimming or case folding.
- On Windows, restrict access to `%APPDATA%\cipherion-cli` with your user account settings if the machine is shared.

## Contributing 🤝
We welcome contributions to enhance **cipherion-cli**! For detailed instructions on how to contribute, please refer to [CONTRIBUTING.md](https://github.com/diptodeepb/cipherion-cli/blob/main/docs/CONTRIBUTING.md) and follow [CODE_OF_CONDUCT.md](https://github.com/diptodeepb/cipherion-cli/blob/main/docs/CODE_OF_CONDUCT.md).

## Disclaimer ⚠️
**cipherion-cli** is intended for educational purposes and personal use only. While this application implements modern authenticated encryption and key wrapping, it does not guarantee complete security against compromised hosts or breaches. Use this tool at your own risk.

## License ℹ️
Released under the terms of [Apache License 2.0](https://github.com/diptodeepb/cipherion-cli/blob/main/LICENSE). Copyright 2024-2026 Diptodeep Biswas.
