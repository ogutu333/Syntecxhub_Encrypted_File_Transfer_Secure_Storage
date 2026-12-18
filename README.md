# Encrypted File Transfer & Secure File Storage

A Python-based cybersecurity project focused on protecting files during encryption, network transfer, and storage.

**Project:** Syntecxhub CyberSecurity Analyst Internship – Project-Based Internship  
**Developer:** Cybersecurity Analyst Intern  
**Language:** Python  
**Status:** Core Implementation Completed | Security Hardening and Testing Completed.

---

## 1. Project Overview

For this project, I developed an encrypted file transfer and secure storage application using Python.

The main idea was to build a system where files could be encrypted before being sent to a server, stored in encrypted form, downloaded again and decrypted by the original client.

I wanted to explore more than just encrypting a file and decrypting it again. I also wanted to understand what happens to a file during the transfer process and what security problems could occur along the way.

Some of the questions I considered while building the project included:

- What happens if someone modifies an encrypted file during transfer?
- How can the application detect corrupted or tampered data?
- What happens if someone tries to decrypt a file using the wrong key?
- Can an attacker manipulate the manifest to change how the application processes a file?
- How do we prevent malicious filenames or paths from accessing files outside the intended storage directory?
- What happens if a transfer fails halfway through?
- Can the server store and return files without having access to the encryption keys?

These questions influenced the security controls I added throughout development.

The application uses client-side encryption so that the server receives and stores encrypted data rather than the original plaintext file.

## 2. Project Objectives

The main objectives were to:

1. Implement secure file encryption and decryption.
2. Protect encrypted files against unauthorized modification.
3. Divide larger files into smaller encrypted chunks.
4. Derive separate cryptographic keys for different purposes.
5. Protect key material using password-based key derivation.
6. Validate file metadata and encrypted chunks before processing them.
7. Build an API that accepts encrypted uploads and provides encrypted downloads.
8. Prevent unsafe file handling, path traversal, and accidental overwriting.
9. Test normal operations as well as invalid, unexpected, and potentially malicious inputs.
10. Document the security decisions, implementation limitations, and areas for future improvement.

## 3. Technologies and Tools

| Technology | Purpose |
|---|---|
| Python 3.13 | Main programming language |
| `cryptography` | Encryption, authenticated encryption, HKDF and HMAC |
| AES-256-GCM | File encryption and authentication |
| HKDF-SHA256 | Deriving separate cryptographic keys |
| HMAC-SHA256 | Authenticating the file manifest |
| SHA-256 | Checking file and encrypted chunk integrity |
| Argon2id / argon2-cffi | Password-based key derivation |
| FastAPI | Building the file transfer API |
| Uvicorn | Running the API server |
| python-multipart | Handling multipart file uploads |
| pytest | Automated testing |
| httpx2 | HTTP client support for API tests |
| Kali Linux | Development and testing environment |
| Git and GitHub | Version control and project documentation |

## 4. How the Application Works

The application follows a client-server architecture.

The client handles encryption and decryption, while the server handles encrypted file storage and retrieval.

The server does not receive the encryption key and does not decrypt uploaded files.

### General transfer process

1. The client selects a file.
2. The application prepares the required cryptographic keys.
3. The original file is divided into chunks.
4. Each chunk is encrypted using AES-256-GCM.
5. Metadata is collected in a manifest.
6. The manifest is authenticated using HMAC-SHA256.
7. The encrypted chunks and manifest are uploaded to the server.
8. The server validates the uploaded data and stores it.
9. The client requests the encrypted file when it needs it.
10. The server returns the encrypted file as a ZIP archive.
11. The client extracts the archive and performs the necessary integrity and authentication checks.
12. The client decrypts the chunks and reconstructs the original file.

The original file is only reconstructed on the client after the relevant verification steps succeed.

## 5. Cryptographic Implementation

One of the main parts of this project was understanding how to use different cryptographic mechanisms together rather than relying on encryption alone.

### 5.1 AES-256-GCM Encryption

I used AES-256-GCM for file encryption.

AES provides confidentiality, while GCM also provides authenticated encryption. This means the application can detect unauthorized changes to encrypted data during decryption.

I chose AES-GCM because encrypting a file should not only prevent someone from reading its contents; it should also help detect whether the encrypted data has been modified.

Each encrypted chunk uses a nonce. A fresh nonce is generated for each encryption operation to avoid reusing the same nonce with the same key.

If encrypted data is modified, the authentication check fails instead of allowing the application to silently accept altered content.

### 5.2 File Chunking

I implemented chunk-based encryption using 1 MB chunks.

Instead of reading and encrypting an entire file as one large block, the application processes it in smaller sections.

This was useful for:

- Keeping memory usage more manageable.
- Supporting larger files without loading the entire file into memory.
- Tracking each encrypted section separately.
- Checking individual chunks for integrity.
- Detecting missing, reordered, or modified chunks during reconstruction.

The application also handles empty files and validates the expected chunk count and file size.

### 5.3 HKDF-SHA256 Key Derivation

I implemented HKDF using SHA-256 to derive separate keys for different cryptographic purposes.

The reason for separating keys is to avoid using the same key material for unrelated operations.

The application derives separate encryption and authentication keys rather than reusing one key for both AES-GCM encryption and manifest authentication.

This follows the principle of cryptographic key separation.

### 5.4 HMAC-SHA256 Manifest Authentication

The application uses a manifest to keep track of information needed to reconstruct and verify a file.

The manifest contains information such as:

- File metadata.
- Encryption and key derivation information.
- Chunk ordering.
- Expected chunk names.
- Chunk sizes and hashes.
- Original file size and hash.

I added HMAC-SHA256 authentication because ordinary hashes alone cannot prove that metadata came from a trusted source.

An attacker could potentially modify a manifest and calculate new ordinary hashes for altered data. HMAC adds a keyed authentication check, making unauthorized changes detectable by a client that holds the correct authentication key.

The client verifies the manifest authentication before trusting its contents.

The server does not verify the HMAC because it does not possess the client's authentication key. It performs structural and integrity checks on the uploaded data, while the client performs the cryptographic authentication checks before decryption.

### 5.5 SHA-256 Integrity Checks

SHA-256 is used to calculate hashes for encrypted chunks and the original file.

These hashes help the application identify:

- Modified encrypted chunks.
- Corrupted data.
- Missing or unexpected content.
- Differences between the original file and the reconstructed file.

After decryption, the application checks the reconstructed file's expected size and hash.

This gives the client another way to confirm that the downloaded file matches the original.

### 5.6 Password-Based Key Protection

I added a password-based key management component using Argon2id through `argon2-cffi`.

Argon2id is designed to make password guessing more expensive by requiring computational and memory resources.

The purpose of this component is to protect key material through password-based derivation rather than relying on a password being used directly as an encryption key.

This is an important distinction: passwords and cryptographic keys are not interchangeable.

---

## 6. Security Hardening and Improvements

A significant part of the project involved going back through the implementation and hardening it.

I did not want the application to work only when everything was correct. I also wanted to test how it behaved when files, metadata, paths, keys or encrypted content were invalid.

The following are some of the important security improvements made during development.

### 6.1 Strict Manifest Validation

The manifest is important because it tells the application how to process and reconstruct the encrypted file.

I added validation to prevent the application from blindly trusting metadata supplied alongside an uploaded file.

The validation checks include:

- Expected manifest structure and fields.
- Supported encryption and key derivation algorithms.
- Expected authentication information.
- Valid chunk metadata.
- Expected chunk ordering.
- Valid chunk names.
- Expected chunk counts.
- File size and chunk size consistency.

The client authenticates the manifest before relying on its metadata.

This helps reduce the risk of malformed or manipulated metadata affecting the decryption process.

### 6.2 Chunk Validation

I added checks to make sure that encrypted chunks match what the manifest describes.

The application checks expected chunk names, sizes, ordering and SHA-256 hashes.

This helps identify missing chunks, unexpected chunks, corrupted content and attempts to change the structure of a transferred file.

The server also checks the expected encrypted chunk sizes and hashes before accepting and storing an upload.

### 6.3 Wrong-Key and Tampering Detection

I tested how the application behaves when someone attempts to decrypt a file using an incorrect key.

I also tested what happens when encrypted data is modified.

AES-GCM authentication should reject modified ciphertext or an incorrect key rather than producing accepted plaintext.

The manifest HMAC provides an additional authentication check before the client processes the file metadata.

These tests helped confirm that the application does not simply assume downloaded data is trustworthy.

### 6.4 Filename and Path Traversal Protection

File paths are another important area of security.

An application that accepts filenames or paths from external input must be careful not to allow someone to access or overwrite files outside the intended directories.

I added filename and path validation to reduce the risk of path traversal.

I also added checks around file handling to reject unsafe paths and symbolic links in sensitive file-processing operations.

The intention is to make sure that files are processed only within the expected locations and that external input cannot freely determine where application files are read or written.

### 6.5 Symbolic Link Protection

I added symbolic link checks during file handling.

A symbolic link can point to a different file or directory from the path that appears to be supplied.

Without appropriate checks, an application could unintentionally read or write outside its intended working directory.

Rejecting unsafe symbolic links helps reduce this risk.

### 6.6 File Size and Resource Limits

I added checks around file sizes, chunk sizes, and manifest processing.

This is important because an application that accepts files from external users should not assume that every uploaded file is reasonable.

Large or malformed inputs can consume excessive memory, disk space or processing time.

The client-side processing also uses bounded reads and chunk-based handling to avoid unnecessarily loading entire files into memory.

The implementation includes rejection of files exceeding its configured size limit, including tests for files larger than 1 GB.

These controls help reduce the risk of resource exhaustion, although additional request-body and deployment limits are still needed for production use.

### 6.7 Safe Decryption and Output Publication

I paid particular attention to what happens when decryption fails.

I did not want the application to leave behind a partially reconstructed file that could be mistaken for a successfully decrypted file.

The application writes decrypted content to a temporary output file and only publishes the final output after the required verification steps succeed.

The implementation also uses exclusive file creation to avoid accidentally overwriting an existing temporary file.

If an error occurs during decryption, the temporary output is cleaned up.

This helps prevent incomplete or unverified output from being treated as a valid file.

### 6.8 Atomic File Handling

I added safer file publication behaviour so that the final output is not exposed as a completed file before verification has finished.

The application uses a temporary file and publishes the final output only after successful processing.

This reduces the risk of leaving partially written output in the final destination when an operation fails.

### 6.9 Encrypted Storage and File Permissions

The server stores encrypted data rather than the original plaintext file.

The upload implementation uses a staging directory while processing incoming data. Once the upload has passed the required checks, the completed upload is published into its storage location.

The application also applies restrictive permissions to relevant storage directories and files.

This helps reduce accidental exposure of stored data and prevents incomplete uploads from being treated as completed ones.

### 6.10 Safe Upload Validation

I implemented server-side validation for uploaded manifests and encrypted chunks.

The server checks that:

- The uploaded manifest can be parsed.
- The manifest structure is valid.
- The expected chunk names and counts are present.
- Chunk sizes match the expected values.
- Chunk hashes match the supplied values.
- The upload is stored using the expected application-controlled structure.

The server does not accept the manifest as proof that the file is cryptographically authentic. That verification requires the client's secret authentication key and is performed by the client during decryption.

### 6.11 Safe Download Handling

I also implemented the download side of the API.

The server validates the requested upload identifier, checks the stored manifest and encrypted chunks, verifies stored chunk sizes and hashes, and packages the encrypted data into a ZIP archive.

The download endpoint uses a disk-backed temporary archive before streaming the response.

This allows the client to retrieve the encrypted data without the server needing to decrypt it.

### 6.12 Upload Identifier Validation

The download endpoint validates upload identifiers using the expected UUID format.

This helps prevent arbitrary user-supplied identifiers from being treated as filesystem paths.

It is another layer of protection against unsafe file access and path manipulation.

### 6.13 Error Handling and Cleanup

I added error handling around encryption, decryption, upload processing and download packaging.

The intention was to make sure that failures do not leave behind partially processed files or cause the application to continue with invalid data.

Temporary files and resources are cleaned up when processing fails.

I also added tests for failure scenarios rather than focusing only on successful operations.

---

## 7. FastAPI Server Implementation

After building and hardening the local encryption and file-processing components, I extended the project to include a FastAPI server.

This allowed me to test the actual transfer process instead of stopping at local encryption and decryption.

The server has three main endpoints.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Checks whether the API is running |
| POST | `/uploads` | Receives and validates encrypted uploads |
| GET | `/uploads/{upload_id}` | Retrieves an encrypted upload as a ZIP archive |

### Health Check

The health endpoint returns information about the API service.

It is useful for checking whether the server is running before attempting a transfer.

### Encrypted Upload

The upload endpoint receives the encrypted file data and its manifest.

It performs structural validation and checks the encrypted chunks before storing them.

The original plaintext file and the client's encryption key are not sent to the server.

### Encrypted Download

The download endpoint accepts an upload identifier and retrieves the corresponding encrypted data.

It validates the stored data and returns a ZIP archive containing the manifest and encrypted chunks.

The client then extracts and decrypts the downloaded content.

---

## 8. Testing and Validation

Testing became an important part of this project.

I used pytest to test individual components and the interactions between them.

Rather than only checking whether encryption and decryption worked, I added tests for incorrect inputs, tampered data, invalid metadata, unsafe paths and failed operations.

The test suite grew as the project developed, from the initial encryption tests to the complete client-server transfer tests.

### Areas Covered by Testing

| Area | What I tested |
|---|---|
| Key generation | Correct key generation and expected key properties |
| Encryption | AES-256-GCM encryption |
| Decryption | Successful recovery of the original file |
| Wrong keys | Rejection of incorrect encryption keys |
| Ciphertext tampering | Detection of modified encrypted data |
| Chunking | Correct handling and reconstruction of chunks |
| Empty files | Handling files with no content |
| Randomized encryption | Different encryption outputs for repeated encryption operations |
| Manifest authentication | Rejection of invalid or modified authentication data |
| Manifest validation | Handling malformed and unsupported metadata |
| Chunk integrity | Detection of modified or corrupted chunks |
| File paths | Rejection of unsafe filenames and paths |
| Symbolic links | Rejection of unsafe symbolic link inputs |
| Resource limits | Rejection of files beyond configured limits |
| Output handling | Cleanup and safe publication after successful verification |
| API uploads | Validation and storage of encrypted uploads |
| API downloads | Validation and retrieval of stored encrypted data |
| End-to-end transfer | Encryption, upload, download, extraction, decryption and hash comparison |

### End-to-End Testing

One of the most important tests checks the complete transfer process.

The test performs the following operations:

1. Encrypts a test file.
2. Uploads the encrypted data to the FastAPI server.
3. Downloads the encrypted upload.
4. Extracts the downloaded ZIP archive.
5. Decrypts the downloaded content.
6. Compares the SHA-256 hash of the reconstructed file with the original file.

This test is useful because it checks whether the separate components work together, rather than only testing them independently.

### Latest Test Result

**102 tests passed.**

The full test suite completed successfully:

```text
102 passed
```

This confirms that the implemented functionality passed the automated tests included in the project. It does not mean that the application has been proven free of every possible security vulnerability.

---

## 9. Running the Project

### Create a virtual environment

```bash
python -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

### Install dependencies

```bash
python -m pip install -r requirements.txt
```

### Run the test suite

```bash
python -m pytest -q
```

### Start the API server

```bash
uvicorn server.main:app --host 127.0.0.1 --port 8000
```

### Check the server health

In another terminal:

```bash
curl http://127.0.0.1:8000/health
```

### Open the API documentation

With the server running, visit:

```text
http://127.0.0.1:8000/docs
```

FastAPI provides interactive API documentation that can be used to inspect and test the available endpoints.

---

## 10. Security Considerations and Current Limitations

Although the project includes several security controls, there are still areas that need further work before it could be considered suitable for production deployment.

I have kept these limitations visible because they are important when evaluating the security of the application.

| Area | Current status |
|---|---|
| AES-256-GCM encryption | Implemented |
| Chunk-based encryption | Implemented |
| HKDF key separation | Implemented |
| HMAC manifest authentication | Implemented on the client |
| SHA-256 integrity checks | Implemented |
| Argon2id password-based key derivation | Implemented in key management |
| Client-side decryption | Implemented |
| Encrypted upload and storage | Implemented |
| Encrypted download | Implemented |
| Manifest and chunk validation | Implemented |
| Path and file handling protections | Implemented |
| Automated tests | Implemented; 102 passing |
| HTTPS/TLS deployment | Not yet implemented |
| User authentication | Not yet implemented |
| User authorization and ownership checks | Not yet implemented |
| SQLite metadata management | Not yet implemented |
| Production request-body limits | Further deployment hardening required |
| Wazuh/SIEM integration | Not yet implemented |
| Centralized security monitoring | Not yet implemented |

### Why These Limitations Matter

**HTTPS/TLS:** Encryption protects the file contents, but a production deployment should also protect communication between the client and server using properly configured HTTPS.

**Authentication and authorization:** The current API does not implement user accounts, identity verification, or per-user ownership controls. These would be necessary to prevent unauthorized users from accessing other users' uploads.

**Request limits:** Application-level file and chunk validation is useful, but production deployments also need request-body limits and appropriate reverse-proxy or server configuration to control resource consumption before the endpoint processes an upload.

**Database management:** A database such as SQLite could be introduced to manage upload metadata, ownership, and file records more systematically.

**SOC monitoring:** The project was developed with security operations in mind, but Wazuh integration and centralized security monitoring have not yet been implemented. These would be useful future additions for monitoring suspicious upload activity, repeated validation failures, and unusual access patterns.

The server also does not verify the manifest HMAC because it does not hold the client's authentication key. This is intentional in the current client-side encryption design. The client performs that authentication check before decryption.

---

## 11. What I Learned

This project gave me practical experience with several areas of cybersecurity and secure software development.

Some of my biggest learning points were:

- Understanding the difference between encryption and authenticated encryption.
- Learning why AES-GCM requires careful nonce handling.
- Understanding why cryptographic keys should be separated by purpose.
- Learning why a password should not be used directly as an encryption key.
- Understanding the difference between a SHA-256 hash and an HMAC.
- Learning why metadata also needs authentication and validation.
- Understanding how chunking can improve file processing and integrity checking.
- Recognizing how unsafe file paths and symbolic links can introduce security issues.
- Learning how to handle failed operations without leaving behind incomplete output.
- Understanding the security responsibilities of both a client and a server.
- Using automated tests to check security-related failure scenarios.
- Building and testing API endpoints with FastAPI.

One of the biggest lessons for me was that implementing encryption is only one part of building a secure application. File handling, input validation, key management, error handling, resource limits and server-side controls are also important.

I also learned that a system can pass its functional tests and still have security limitations that need to be documented and addressed before production use.

## 12. Possible Future Improvements

Some areas I would like to explore further include:

- Adding HTTPS/TLS with proper certificate validation.
- Implementing user authentication and authorization.
- Introducing upload ownership checks.
- Adding a database for upload metadata and user records.
- Improving request-size and rate limiting.
- Adding structured security event logging.
- Integrating Wazuh for centralized monitoring.
- Developing alerts for suspicious upload and download activity.
- Adding more deployment and integration security tests.

These improvements would help move the project from a locally tested secure file transfer application towards a more complete service with stronger operational security.

*This project was developed as part of my hands-on cybersecurity training. It reflects my learning and practical implementation of cryptographic controls, secure file processing, API development, security testing and application hardening.*