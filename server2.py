import socket
import os
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = '127.0.0.1'
PORT = 65432      

# Generate DH parameters (normally predefined in real TLS)
parameters = dh.generate_parameters(generator=2, key_size=2048)

# Server key pair
server_private_key = parameters.generate_private_key()
server_public_key = server_private_key.public_key()

# Start server
print("🔒 TLS Server is starting...")
server = socket.socket()
server.bind((HOST, PORT))
server.listen(1)
print(f"👂 Listening on {HOST}:{PORT} ...")

conn, addr = server.accept()
print(f"✅ Client connected from {addr}")

# Send server public key
print("🤝 Starting TLS Handshake...")
server_pub_bytes = server_public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
conn.sendall(server_pub_bytes)
print("🔐 Handshake finished! Now using secure channel.\n")

# Receive client public key
client_pub_bytes = conn.recv(4096)
client_public_key = serialization.load_pem_public_key(client_pub_bytes)

# Generate shared key
shared_key = server_private_key.exchange(client_public_key)

# Derive AES key
aes_key = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=b'handshake data'
).derive(shared_key)

aesgcm = AESGCM(aes_key)

while True:
    data = conn.recv(4096)
    if not data:
        break

    nonce = data[:12]
    ciphertext = data[12:]

    message = aesgcm.decrypt(nonce, ciphertext, None)
    print("Client:", message.decode())

    response = b"Hello from server"
    nonce = os.urandom(12)
    encrypted = nonce + aesgcm.encrypt(nonce, response, None)
    conn.sendall(encrypted)

conn.close()