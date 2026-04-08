import socket
import os
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = '127.0.0.1'
PORT = 65432

# Connect to server
client = socket.socket()
client.connect((HOST, PORT))
print("✅ Connected to server!")

print("🤝 Starting TLS Handshake...")
# Receive server public key
server_pub_bytes = client.recv(4096)
server_public_key = serialization.load_pem_public_key(server_pub_bytes)

# Use same parameters from server
parameters = server_public_key.parameters()

# Client key pair
client_private_key = parameters.generate_private_key()
client_public_key = client_private_key.public_key()

# Send client public key
client_pub_bytes = client_public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
client.sendall(client_pub_bytes)
print("🔐 Handshake finished! Now using secure channel.\n")

# Generate shared key
shared_key = client_private_key.exchange(server_public_key)

# Derive AES key
aes_key = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=b'handshake data'
).derive(shared_key)

aesgcm = AESGCM(aes_key)

while True:
    message = input("You: ").encode()
    if message.lower() in ['exit', 'quit']:
        break

    nonce = os.urandom(12)
    encrypted = nonce + aesgcm.encrypt(nonce, message, None)
    client.sendall(encrypted)

    data = client.recv(4096)
    nonce = data[:12]
    ciphertext = data[12:]

    response = aesgcm.decrypt(nonce, ciphertext, None)
    print("Server:", response.decode())