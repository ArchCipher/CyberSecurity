#!/usr/bin/env python3

import sys
from pathlib import Path
from getpass import getpass
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

# public and private key
HOME_DIR = Path.home()
PUBLIC_KEY = ".00101010.pky"
PRIVATE_KEY = ".00101010.eky"
PUBLIC_KEY_PATH = Path(HOME_DIR/PUBLIC_KEY)
PRIVATE_KEY_PATH = Path(HOME_DIR/PRIVATE_KEY)
MINIMUM_PASSWORD_LEN = 16

class CryptoRSA():

    @staticmethod
    def get_password() -> bytes:
        # raises EOFError
        password = getpass("Enter the secret password: ")
        while len(password) < MINIMUM_PASSWORD_LEN:
            password = getpass(f"Password must be at least {MINIMUM_PASSWORD_LEN} characters.\nEnter a secret password: ")
        return password.encode()

    @staticmethod
    def generate_rsa_keys():
        private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )
        return private_key, private_key.public_key()

    @staticmethod
    # raises OSError
    def load_private_key(path, password):
        with open(path, "rb") as key_file:
            private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=password,
        )
        return private_key

    @staticmethod
    # raises OSError
    def load_public_key(path):
        with open(path, "rb") as key_file:
            public_key = serialization.load_pem_public_key(
            key_file.read(),
        )
        return public_key

    @staticmethod
    def serialise_keys(private_key, public_key, password):
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password)
            # encryption_algorithm=serialization.NoEncryption()
        )
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return private_pem, public_pem

    @staticmethod
    # raises ValueError
    def encrypt(data, public_key):
        return public_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

    # raises ValueError
    @staticmethod
    def decrypt(ciphertext, private_key):
        return private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

def main(argv=None) -> int:
    if PRIVATE_KEY_PATH.is_file() and PUBLIC_KEY_PATH.is_file():
        print(f"RSA key pair already exists in {HOME_DIR}.")
        print(f"Private key: {PRIVATE_KEY}, public key: {PUBLIC_KEY}")
        return 0
    crypto_rsa = CryptoRSA()
    try:
        password = crypto_rsa.get_password()
    except EOFError:
        return 0
    private_key, public_key = crypto_rsa.generate_rsa_keys()
    private_pem, public_pem = crypto_rsa.serialise_keys(private_key, public_key, password)
    try:
        PRIVATE_KEY_PATH.write_bytes(private_pem)
        PUBLIC_KEY_PATH.write_bytes(public_pem)
        print(f"RSA key pair generated in {Path.home()}.")
    except OSError as e:
        print(f"Error: {e}")
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
