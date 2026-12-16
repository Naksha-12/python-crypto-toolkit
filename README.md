# Python Cryptography Toolkit

A command-line cryptography utility built in Python demonstrating symmetric encryption, asymmetric digital signatures, and cryptographic hashing. Developed as part of the Cyber Security Internship at Codec Technologies.

## Features
- **AES Symmetric Encryption & Decryption:** Uses Fernet (AES-128-CBC + HMAC-SHA256 authentication) to securely encrypt and decrypt local files.
- **RSA Asymmetric Keys & Digital Signatures:** Generates 2048-bit RSA public/private PEM key pairs and signs/verifies messages using PSS padding with SHA-256.
- **SHA-256 File Integrity Verification:** Computes chunked SHA-256 digests to detect unauthorized file modifications.

## Setup & Usage

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
'