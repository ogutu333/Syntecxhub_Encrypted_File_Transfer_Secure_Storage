# Encrypted File Transfer & Secure File Storage

**Syntecxhub CyberSecurity Analyst Internship Project**

## 1. Project Overview

This project implements a Python-based encrypted file transfer and secure storage system. It focuses on protecting files during encryption, transfer and storage while maintaining data integrity and confidentiality.

The system uses AES-256-GCM for authenticated encryption, HKDF-SHA256 for key derivation, and HMAC-SHA256 for manifest authentication.

A FastAPI backend accepts encrypted file uploads, stores encrypted chunks and provides a download endpoint. Decryption takes place on the client side.

## 2. Project Objectives

- Implement secure file encryption and decryption.
- Protect file confidentiality using authenticated encryption.
- Divide files into manageable encrypted chunks.
- Verify file integrity during transfer and reconstruction.
- Store encrypted data on the server rather than plaintext.
- Apply restrictive filesystem permissions.
- Test security controls against invalid, tampered and unexpected input.

## 3. Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python |
| Encryption | AES-256-GCM |
| Key derivation | HKDF-SHA256 |
| Manifest authentication | HMAC-SHA256 |
| Password-based key protection | Argon2 |
| API framework | FastAPI |
| API server | Uvicorn |
| Testing | Pytest |
| Development environment | Kali Linux |

## 4. System Architecture

The system follows a client-server architecture.

### Client

1. Reads the original file.
2. Divides the file into 1 MB chunks.
3. Encrypts each chunk using AES-256-GCM.
4. Derives separate encryption and authentication keys using HKDF-SHA256.
5. Generates a manifest containing chunk metadata and integrity information.
6. Authenticates the manifest using HMAC-SHA256.

### Server

1. Receives the manifest and encrypted chunks through the upload API.
2. Validates the manifest structure and supported algorithms.
3. Checks uploaded chunk filenames, sizes and SHA-256 hashes.
4. Stores encrypted chunks and the manifest.
5. Provides a ZIP download containing the encrypted data.

### Client-side recovery

1. Downloads the encrypted archive.
2. Extracts the manifest and encrypted chunks.
3. Verifies the manifest HMAC.
4. Verifies chunk integrity.
5. Decrypts and reconstructs the original file.
6. Verifies the reconstructed file's SHA-256 hash.

The server does not receive the client's encryption key or decrypt uploaded files.

## 5. Cryptographic Security Controls

**AES-256-GCM**

Provides authenticated encryption and confidentiality for individual file chunks.

**HKDF-SHA256**

Derives separate encryption and authentication keys from the supplied key material and a random salt.

**HMAC-SHA256**

Authenticates the manifest to detect unauthorised modification of its metadata.

**SHA-256**

Verifies encrypted chunk integrity and validates the reconstructed original file.

**Argon2**

Used in the password-based key management component to derive key material from passwords.

## 6. API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Checks API availability |
| POST | `/uploads` | Uploads encrypted chunks and manifest |
| GET | `/uploads/{upload_id}` | Downloads an encrypted ZIP archive |

Interactive API documentation is available at `/docs` while the local server is running.

## 7. Installation and Setup

Create and activate a virtual environment:

```bash
python -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## 8. Running the API

Start the local API server:

```bash
uvicorn server.main:app --host 127.0.0.1 --port 8000
```

Check API health:

```bash
curl http://127.0.0.1:8000/health
```

Open API documentation:

```text
http://127.0.0.1:8000/docs
```

The server is configured for local development. Do not expose it to an untrusted network.

## 9. Running Tests

Run the complete test suite:

```bash
python -m pytest -q
```

The project has reached **102 passing tests** during development.

Tests cover:

- Encryption and decryption.
- Key derivation.
- Manifest authentication.
- Chunk integrity validation.
- Invalid and tampered encrypted data.
- File and directory validation.
- Upload and download functionality.
- Storage permissions.
- End-to-end encrypted file transfer and recovery.

## 10. Security Considerations and Limitations

Implemented security controls include authenticated encryption, manifest authentication, SHA-256 integrity checks, input validation, restricted storage permissions and temporary staging during uploads.

The current implementation is a local development and portfolio project. It is not yet a production-ready file transfer service.

The following improvements remain planned:

- TLS/HTTPS for network transport.
- User authentication and authorisation.
- SQLite-based upload metadata management.
- Server-side request-size limits and production deployment protections.
- Security event logging and Wazuh integration.
- Additional operational monitoring and access auditing.

The server validates the uploaded manifest structure and chunk hashes, but it does not verify the client's HMAC because it does not possess the client's authentication key. HMAC verification takes place during client-side decryption.

## 11. Project Learning Outcomes

This project provided practical experience with:

- Applied cryptography and authenticated encryption.
- Secure file handling and chunked processing.
- Key derivation and key management.
- API development using FastAPI.
- Input validation and file integrity verification.
- Security-focused testing and failure handling.
- Designing a client-server workflow with confidentiality in mind.

**Project:** Encrypted File Transfer & Secure File Storage
**Role:** CyberSecurity Analyst Intern (Project-Based)
**Language:** Python
