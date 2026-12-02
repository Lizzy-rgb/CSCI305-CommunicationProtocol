# From the documentation webpage, under THE HAZARDOUS MATERIALS LAYER on the left
# of the webpage, we will use:
# Primitives -> Asymmetric algorithms -> RSA for key generation, digital signature, and
#   encryption/decryption.
# Primitives -> Message digests (Hashing) for providing a hash function to digital signatures.
# Primitives -> Asymmetric algorithms -> Diffie-Hellman key exchange (with forward secrecy)
#   to generate a shared secret over an insecure communication channel.
# Primitives -> Authenticated encryption -> AESGCM for symmetric encryption and decryption using
#   AES with GCM mode of operation.
# Primitives -> Serialization for creating raw bytes from objects. These raw bytes can be transmitted
#   over insecure communication channel.

import socket
import struct
import json
import base64
import time
import os
import random
from cryptography.hazmat.primitives.asymmetric import rsa, padding, dh
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key, load_der_parameters
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ===================================================================
# Setup Phase: Using pre-defined Diffie-Hellman parameters for both
#              the server and the client
#              RFC 3526 , 2048-bit MODP Group
# ===================================================================
known_g = 2     # Standard generator
known_p = int(  # known prime
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16
    )

# ============================================================================
# This function derives a shared secret key between the server and the client
#     using Diffie-Hellmen.
#
# Inputs:
#     private_key: The DH private key of the client
#     peer_raw_dh_public_key: The DH public key of the server in raw bytes
#
# Returns:
#     Derived shared secret key
# ============================================================================
def generate_diffie_hellman_secret_key(private_key, peer_raw_dh_public_key):
    
    # Load the DER bytes into a public key object
    peer_public_key = load_der_public_key(peer_raw_dh_public_key)

    shared_key = private_key.exchange(peer_public_key)

    # From the generated shared key, we want to use a hash function to generate
    # a 32-byte secret key
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=None
    ).derive(shared_key)

    return derived_key

# RSA-PSS with SHA-256, MGF1-SHA-256, max salt length.
def rsa_sign(private_key, data: bytes) -> bytes:
    return private_key.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )

def rsa_verify(public_key, data: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False

# Messages are length-prefixed (4-byte big-endian) UTF-8.
def send_string(connection: socket, message: str):
    data = message.encode('utf-8')
    connection.sendall(struct.pack('!I', len(data)) + data)

def send_JSON(connection: socket, dictionary: dict):
    send_string(connection, json.dumps(dictionary))

# Raises ConnectionError if the peer closes before n bytes arrive.
def receive_exact(connection: socket, n: int) -> bytes:
    data = b''
    while len(data) < n:
        chunk = connection.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Connection closed by peer")
        data += chunk
    return data

def receive_string(connection: socket) -> str:
    length = struct.unpack('!I', receive_exact(connection, 4))[0]
    return receive_exact(connection, length).decode('utf-8')

def recieve_encrypted_string(connection: socket, key: bytes) -> str:
    nonce = connection.recv(12)
    print('Recevied Nonce')
    print(nonce) #debug
    length = struct.unpack('!I', receive_exact(connection, 4))[0]
    print('Recieved Message Length')
    print(length)
    encrypted_data = receive_exact(connection, length)
    print('Recieved Data')
    print(encrypted_data) #debug

    print('Secret Key')
    print(key)

    cipher = AESGCM(key)
    decrypted_data = cipher.decrypt(nonce, encrypted_data, None)
    return decrypted_data.decode('utf-8')

def receive_JSON(connection: socket) -> dict:
    return json.loads(receive_string(connection))

def receive_encrypted_JSON(connection: socket, key: bytes) -> dict:
    return json.loads(recieve_encrypted_string(connection, key))

# =======================================================
# This is the main entry point of the client's operations
#
# Use the following function to send a message to the server:
#     client_socket.sendall()
#
# Use the following function to receive a message from the server:
#     client_socket.recv()
#
# =======================================================
def run_client():
    # Connect to server
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.connect(('127.0.0.1', 8080))
    print("Connected to server.")

    # Meter's RSA identity keypair, regenerated each run
    rsa_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_public_key = rsa_private_key.public_key()

    # Swap RSA public keys (DER, base64): receive the server's first, then send ours
    server_rsa_public_key = load_der_public_key(base64.b64decode(receive_JSON(client_socket)["key"]))
    der = rsa_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    send_JSON(client_socket, {"type": "rsa_key", "key": base64.b64encode(der).decode('utf-8')})

    # Recieve KeyGen
    dh_key_gen = load_der_parameters(base64.b64decode(receive_JSON(client_socket)["param"]))

    # Generate Diffie-Hellman Secret Key
    dh_private_key = dh_key_gen.generate_private_key()
    dh_public_key = dh_private_key.public_key()

    # Swap DH public keys (DER, base64): server sends first, then receives the meter's
    server_dh_public_key = load_der_public_key(base64.b64decode(receive_JSON(client_socket)["key"]))
    der = dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    send_JSON(client_socket, {"type": "dh_key", "key": base64.b64encode(der).decode('utf-8')})
    print('Recived Meter Public Key')
    print(server_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
    print('sent meter public key')
    print(dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
    
    # Generate Diffie-Hellman Secret Key
    secret_key = generate_diffie_hellman_secret_key(dh_private_key, server_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))

    service_on = True

    while True:
        try:
            message = receive_encrypted_JSON(client_socket, secret_key)
        except ConnectionError:
            print("Server closed the connection.")
            break

        # Drop any command whose signature doesn't verify against the server's key
        payload = message["payload"].encode('utf-8')
        if not rsa_verify(server_rsa_public_key, payload, base64.b64decode(message["sig"])):
            print("Rejected command: invalid signature")
            continue

        request = json.loads(payload)["request"]

        print(f"Received request: {request}")

        if request == "report":
            send_JSON(client_socket, {"reading": random.randint(0, 10000), "timestamp": int(time.time())})
        elif request == "stopservice":
            service_on = False
            send_string(client_socket, "Service stopped")
        elif request == "startservice":
            service_on = True
            send_string(client_socket, "Service started")
        else:
            send_string(client_socket, "Unknown request")

    client_socket.close()

if __name__ == "__main__":
    run_client()
