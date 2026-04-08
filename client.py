import socket
import time

# ======================
# BABY TLS CLIENT
# ======================

HOST = '127.0.0.1'
PORT = 65432

# Same secret key as server (hard-coded)
SECRET_KEY = 42

def simple_encrypt(message: str, key: int) -> bytes:
    return bytes([ord(c) ^ key for c in message])

def simple_decrypt(encrypted: bytes, key: int) -> str:
    return ''.join(chr(b ^ key) for b in encrypted)

print("🔒 BabyTLS Client is starting...")

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect((HOST, PORT))
print("✅ Connected to server!")

# --- BabyTLS Handshake ---
print("🤝 Starting BabyTLS Handshake...")

# Send Client Hello
client.sendall(b"Client Hello - Let's talk securely!")

# Receive Server response
response = client.recv(1024).decode()
print(f"Received from server: {response}")

# Receive handshake complete message
handshake_done = client.recv(1024).decode()
print(f"Server says: {handshake_done}")

print("🔐 Handshake finished! Now using secure channel.\n")

# --- Secure Communication Loop ---
try:
    while True:
        message = input("You (type message to server): ")
        if message.lower() in ['exit', 'quit']:
            break
            
        # Encrypt and send
        encrypted = simple_encrypt(message, SECRET_KEY)
        client.sendall(encrypted)
        
        # Receive reply
        encrypted_reply = client.recv(1024)
        reply = simple_decrypt(encrypted_reply, SECRET_KEY)
        print(f"Server replied: {reply}\n")
        
except KeyboardInterrupt:
    print("\nClient shutting down...")
finally:
    client.close()