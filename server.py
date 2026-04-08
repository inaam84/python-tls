import socket

# ======================
# BABY TLS SERVER
# ======================

HOST = '127.0.0.1'  # localhost
PORT = 65432        # any free port

# Our super secret key (hard-coded for now)
SECRET_KEY = 42     # Simple number for XOR encryption

def simple_encrypt(message: str, key: int) -> bytes:
    """Very simple XOR encryption"""
    return bytes([ord(c) ^ key for c in message])

def simple_decrypt(encrypted: bytes, key: int) -> str:
    """Decrypt XOR"""
    return ''.join(chr(b ^ key) for b in encrypted)

print("🔒 BabyTLS Server is starting...")
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((HOST, PORT))
server.listen(1)

print(f"👂 Listening on {HOST}:{PORT} ...")
conn, addr = server.accept()
print(f"✅ Client connected from {addr}")

# --- BabyTLS Handshake ---
print("🤝 Starting BabyTLS Handshake...")

# Receive Client Hello
client_hello = conn.recv(1024).decode()
print(f"Received: {client_hello}")

# Send Server Hello + fake certificate
server_hello = "Server Hello! I am the real BabyTLS server"
fake_cert = "BabyTLS-CERT-12345-TrustMeImReal"
conn.sendall(f"{server_hello}|{fake_cert}".encode())

print("Sent server hello and fake certificate")

# Tell client we're ready
conn.sendall(b"Handshake complete! Use secret key now.")


# --- Secure Communication Loop ---
try:
    while True:
        # Receive encrypted message from client
        encrypted_data = conn.recv(1024)
        if not encrypted_data:
            break
            
        message = simple_decrypt(encrypted_data, SECRET_KEY)
        print(f"🔓 Client said (decrypted): {message}")
        
        # Send reply
        reply = f"I received your message: '{message}'"
        encrypted_reply = simple_encrypt(reply, SECRET_KEY)
        conn.sendall(encrypted_reply)
        
except KeyboardInterrupt:
    print("\nServer shutting down...")
finally:
    conn.close()
    server.close()