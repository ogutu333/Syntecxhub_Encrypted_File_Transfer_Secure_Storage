from client.encryption import generate_key
from client.transfer import encrypt_file, decrypt_file

key = generate_key()

manifest = encrypt_file(
    "test_files/sample.bin",
    "test_files/encrypted",
    key
)

print("Encryption completed.")
print("Chunks:", manifest["total_chunks"])

result = decrypt_file(
    "test_files/encrypted",
    "test_files/reconstructed.bin",
    key
)

print("Decryption completed.")
print("Result:", result["status"])
print("SHA-256:", result["sha256"])
