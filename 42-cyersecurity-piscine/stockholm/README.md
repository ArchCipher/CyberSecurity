# <p align="center"> stockholm - malware </p>

**This project is for educational purposes only. Never use it for malicious purposes. **

Run it only in a virtual machine or container. Linux only.

> **Destructive** `-e` encrypts matching files in place, replaces teh originals, and appends `.ft`. Without the private key and password, the originals cannot be recovered. Use disposable test files.

## Requirements and setup

- Linux, Python 3, `cryptography` (`python3 -m pip install cryptography`)
- Put files in `~/infection` (create it). Only WannaCry extensions are processed; `.ft` files are skipped. Nothing outside `~/infection` is touched.
- There is no target-directory option. Target is always `$HOME/infection`. Nested matching files are included. Do not use `sudo` unless you intend to use root's home directory.

## How it works

Random AES key per file is generated. Data encrypted with Fernet (AES-128-CBC + HMAC-SHA256). AES key wrapped with RSA-2048 OAEP/SHA-256. Layout: `FORTY2!` + 256-byte wrapped key + Fernet token. Reverse unwraps the AES key with the private key. RSA cannot encrypt large data, and Fernet detects wrong keys or tampered files.

### Generate keys

Password: at least 16 characters. Writes `~/.00101010.pky` (public, encryption) and `~/.00101010.eky` (password-protected private, reverse).

> Private key and password must be backed up

```sh
python3 keygen.py
```

Options: `-h/--help`, `-v/--version`, `-e/--encrypt <public key>`, `-r/--reverse <private key>`, `-s/--silent`.

### Encrypt

Appends `.ft` and prints names unless `-s`.

```sh
python3 stockholm -e ~/.00101010.pky
python3 stockholm -s -e ~/.00101010.pky
```

### Reverse

Use the password from key generation.

```sh
python3 stockholm -r ~/.00101010.eky
```

## Resources

[Ransom:Win32/WannaCrypt](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Ransom:Win32/WannaCrypt)
[Cryptography-RSA](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/)
