import os
import hashlib
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding


# ==========================================
# 1. SYMMETRIC ENCRYPTION (AES via Fernet)
# ==========================================
def generate_aes_key(key_file="aes_secret.key"):
    key = Fernet.generate_key()
    with open(key_file, "wb") as f:
        f.write(key)
    print(f"[+] AES key saved to '{key_file}'")


def aes_encrypt_file(input_file, output_file, key_file="aes_secret.key"):
    with open(key_file, "rb") as f:
        key = f.read()
    cipher = Fernet(key)

    with open(input_file, "rb") as f:
        plaintext = f.read()

    ciphertext = cipher.encrypt(plaintext)
    with open(output_file, "wb") as f:
        f.write(ciphertext)
    print(f"[+] Encrypted '{input_file}' -> '{output_file}'")


def aes_decrypt_file(input_file, output_file, key_file="aes_secret.key"):
    with open(key_file, "rb") as f:
        key = f.read()
    cipher = Fernet(key)

    with open(input_file, "rb") as f:
        ciphertext = f.read()

    plaintext = cipher.decrypt(ciphertext)
    with open(output_file, "wb") as f:
        f.write(plaintext)
    print(f"[+] Decrypted '{input_file}' -> '{output_file}'")


# ==========================================
# 2. ASYMMETRIC CRYPTOGRAPHY (RSA 2048-bit)
# ==========================================
def generate_rsa_keys(private_file="private_key.pem", public_file="public_key.pem"):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    with open(private_file, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(public_file, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    print(f"[+] RSA keys saved: '{private_file}' and '{public_file}'")


def rsa_sign_message(message, private_file="private_key.pem", sig_file="signature.sig"):
    with open(private_file, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    signature = private_key.sign(
        message.encode("utf-8"),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    with open(sig_file, "wb") as f:
        f.write(signature)
    print(f"[+] Digital signature saved to '{sig_file}'")


def rsa_verify_signature(message, public_file="public_key.pem", sig_file="signature.sig"):
    with open(public_file, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    with open(sig_file, "rb") as f:
        signature = f.read()

    try:
        public_key.verify(
            signature,
            message.encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        print("[SUCCESS] Signature is VALID. Message integrity and authenticity confirmed.")
    except Exception:
        print("[WARNING] Signature is INVALID! Message or signature has been tampered with.")


# ==========================================
# 3. CRYPTOGRAPHIC HASHING (SHA-256)
# ==========================================
def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


# ==========================================
# INTERACTIVE CLI MENU
# ==========================================
def main():
    while True:
        print("\n=== Python Cryptography Toolkit ===")
        print("1. Generate AES Symmetric Key")
        print("2. Encrypt a File (AES)")
        print("3. Decrypt a File (AES)")
        print("4. Generate RSA Key Pair (Public/Private)")
        print("5. Sign a Message (RSA + SHA-256)")
        print("6. Verify a Message Signature (RSA)")
        print("7. Calculate File SHA-256 Hash")
        print("8. Exit")

        choice = input("\nSelect an option (1-8): ").strip()

        try:
            if choice == "1":
                generate_aes_key()
            elif choice == "2":
                src = input("Enter file path to encrypt: ").strip()
                dst = input("Enter output encrypted file path (e.g., secret.enc): ").strip()
                aes_encrypt_file(src, dst)
            elif choice == "3":
                src = input("Enter encrypted file path: ").strip()
                dst = input("Enter output decrypted file path (e.g., restored.txt): ").strip()
                aes_decrypt_file(src, dst)
            elif choice == "4":
                generate_rsa_keys()
            elif choice == "5":
                msg = input("Enter message to sign: ")
                rsa_sign_message(msg)
            elif choice == "6":
                msg = input("Enter original message to verify: ")
                rsa_verify_signature(msg)
            elif choice == "7":
                path = input("Enter file path to hash: ").strip()
                digest = calculate_sha256(path)
                print(f"[+] SHA-256 Digest: {digest}")
            elif choice == "8":
                print("Exiting toolkit.")
                break
            else:
                print("Invalid choice. Enter a number from 1 to 8.")
        except FileNotFoundError as e:
            print(f"[ERROR] File not found: {e.filename}. Make sure you generated keys or entered the right path.")
        except Exception as e:
            print(f"[ERROR] Operation failed: {e}")


if __name__ == "__main__":
    main()
