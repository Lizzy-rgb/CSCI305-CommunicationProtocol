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
from cryptography.exceptions import InvalidSignature, InvalidTag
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

# ============================================================================
# This function signs data with RSA-PSS (SHA-256, MGF1-SHA-256, max salt).
#
# Inputs:
#     private_key: The RSA private key to sign with
#     data: The bytes to be signed
# Returns:
#     The signature
# ============================================================================
def rsa_sign(private_key, data: bytes) -> bytes:
    return private_key.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )

# ============================================================================
# This function verifies an RSA-PSS signature produced by rsa_sign.
#
# Inputs:
#     public_key: The signer's RSA public key
#     data: The bytes that were signed
#     signature: The signature to check
# Returns:
#     True if the signature is valid, False otherwise
# ============================================================================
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

FRESHNESS_WINDOW = 30  # seconds

# Rejects messages whose timestamp is outside the window or whose nonce was
# already seen. Accepted nonces are recorded; expired ones are pruned.
def check_fresh(message: dict, seen_nonces: dict) -> bool:
    now = time.time()
    for nonce, timestamp in list(seen_nonces.items()):
        if now - timestamp > FRESHNESS_WINDOW:
            del seen_nonces[nonce]

    if abs(now - message["timestamp"]) > FRESHNESS_WINDOW or message["nonce"] in seen_nonces:
        return False

    seen_nonces[message["nonce"]] = message["timestamp"]
    return True

# ============================================================================
# This function transmits a string to the client. This function is NOT 
# inherently secure. Message is length-prefixed (4-byte big-endian).
#
# Inputs:
#     connection: The object representing the connection to the client
#     message: The string to be sent
# ============================================================================
def send_string(connection: socket, message: str):
    data = message.encode('utf-8')
    connection.sendall(struct.pack('!I', len(data)) + data)

# ============================================================================
# This function transmits a string to the server, encrypted with AESGCM and DH
# ephemeral keys. Message is length-prefixed (4-byte big-endian).
#
# Inputs:
#     connection: The object representing the connection to the server
#     message: The string to be sent
#     keygen: The common Diffie-Hellman Parameters object to be used for
#             ephemeral key generation
# ============================================================================
def send_encrypted_string(connection: socket, message: str, keygen: dh.DHParameters, reciever_public_key: bytes):
    data = message.encode('utf-8')

    # Send Nonce
    nonce = os.urandom(12) 
    connection.sendall(nonce)

    # Generate Ephemeral Keypair
    ephemeral_private_key = keygen.generate_private_key()
    ephemeral_public_key = ephemeral_private_key.public_key()

    # Send Ephemeral Public Key
    der = ephemeral_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    send_JSON(connection, {"type": "dh_key", "key": base64.b64encode(der).decode('utf-8')})

    # Generate Shared Secret using  Diffie-Hellman
    shared_secret_key = generate_diffie_hellman_secret_key(ephemeral_private_key, reciever_public_key)

    # Encrypt using AESGCM
    cipher = AESGCM(shared_secret_key)
    encypted_data = cipher.encrypt(nonce, data, None)

    # Send the encrypted payload
    connection.sendall(struct.pack('!I', len(encypted_data)) + encypted_data)

# ============================================================================
# This function transmits a dictionary representing a JSON object as a string 
# to the server. This function is NOT inherently secure.
#
# Inputs:
#     connection: The object representing the connection to the server
#     dictionary: the Python dictionary to be converted and sent.
# ============================================================================
def send_JSON(connection: socket, dictionary: dict):
    send_string(connection, json.dumps(dictionary))

# ============================================================================
# This function transmits a dictionary representing a JSON object as a string 
# to the server, encrypted using AESGCM and DH Ephmeral Keys.
#
# Inputs:
#     connection: The object representing the connection to the server
#     dictionary: the Python dictionary to be converted and sent.
#     keygen: The common Diffie-Hellman Parameters object to be used for
#             ephemeral key generation
# ============================================================================
def send_encrypted_JSON(connection: socket, dictionary: dict, keygen: dh.DHParameters, reciver_public_key: bytes):
    send_encrypted_string(connection, json.dumps(dictionary), keygen, reciver_public_key)

# ============================================================================
# This function sends a reply signed with the meter's RSA private key, then
# encrypted. The signature covers the exact serialized payload string. A
# timestamp and random nonce are added to the payload for replay protection.
#
# Inputs:
#     connection: The object representing the connection to the server
#     private_key: The meter's RSA private key
#     reply: The reply dictionary to be signed and sent
#     keygen: The common Diffie-Hellman Parameters object
#     reciver_public_key: The server's DH public key (DER)
# ============================================================================
def send_reply(connection: socket, private_key, reply: dict, keygen: dh.DHParameters, reciver_public_key: bytes):
    payload = json.dumps({
        **reply,
        "timestamp": time.time(),
        "nonce": base64.b64encode(os.urandom(16)).decode('utf-8')
    })
    signature = rsa_sign(private_key, payload.encode('utf-8'))
    send_encrypted_JSON(connection, {
        "type": "reply",
        "payload": payload,
        "sig": base64.b64encode(signature).decode('utf-8')
    }, keygen, reciver_public_key)

# ============================================================================
# This function reads exactly n bytes from a socket.
#
# Inputs:
#     connection: The object representing the connection to the server
#     n: The number of bytes to read
# Returns:
#     The bytes read
# Raises:
#     ConnectionError if the peer closes the connection first
# ============================================================================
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

def recieve_encrypted_string(connection: socket, keygen: dh.DHParameters, reciever_private_key: dh.DHPrivateKey) -> str:
    # Recieve Nonce
    nonce = receive_exact(connection, 12)

    # Recieve Transmiter's ephemeral public key
    ephemeral_public_key = load_der_public_key(base64.b64decode(receive_JSON(connection)["key"]))

    # Generate Shared Secret using Diffie-Hellman
    shared_secret_key = generate_diffie_hellman_secret_key(reciever_private_key, ephemeral_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))

    # Recieve encrypted payload
    length = struct.unpack('!I', receive_exact(connection, 4))[0]
    encrypted_data = receive_exact(connection, length)

    # Decrypt Payload
    cipher = AESGCM(shared_secret_key)
    decrypted_data = cipher.decrypt(nonce, encrypted_data, None)
    return decrypted_data.decode('utf-8')

def receive_JSON(connection: socket) -> dict:
    return json.loads(receive_string(connection))

def receive_encrypted_JSON(connection: socket, keygen: dh.DHParameters, reciever_private_key: bytes) -> dict:
    return json.loads(recieve_encrypted_string(connection, keygen, reciever_private_key))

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

    # Recieve KeyGen, rejecting it unless signed by the server
    message = receive_JSON(client_socket)
    der = base64.b64decode(message["param"])
    if not rsa_verify(server_rsa_public_key, der, base64.b64decode(message["sig"])):
        print("Rejected DH parameters: invalid signature")
        client_socket.close()
        return
    dh_key_gen = load_der_parameters(der)

    # Generate Diffie-Hellman Keypair
    permanent_client_dh_private_key = dh_key_gen.generate_private_key()
    permanent_client_dh_public_key = permanent_client_dh_private_key.public_key()

    # Swap DH public keys (DER, base64): server sends first, then receives the meter's
    # Each DH public key is signed with its sender's RSA key
    message = receive_JSON(client_socket)
    der = base64.b64decode(message["key"])
    if not rsa_verify(server_rsa_public_key, der, base64.b64decode(message["sig"])):
        print("Rejected server DH key: invalid signature")
        client_socket.close()
        return
    permanent_server_dh_public_key = load_der_public_key(der)
    der = permanent_client_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    send_JSON(client_socket, {
        "type": "dh_key",
        "key": base64.b64encode(der).decode('utf-8'),
        "sig": base64.b64encode(rsa_sign(rsa_private_key, der)).decode('utf-8')
    })
    
    # Generate Diffie-Hellman Secret Key
    # secret_key = generate_diffie_hellman_secret_key(dh_private_key, server_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))

    service_on = True
    seen_nonces = {}

    while True:
        try:
            message = receive_encrypted_JSON(client_socket, dh_key_gen, permanent_client_dh_private_key)
        except ConnectionError:
            print("Server closed the connection.")
            break
        except InvalidTag:
            print("Rejected command: decryption failed")
            continue

        # Drop any command whose signature doesn't verify against the server's key
        payload = message["payload"].encode('utf-8')
        if not rsa_verify(server_rsa_public_key, payload, base64.b64decode(message["sig"])):
            print("Rejected command: invalid signature")
            continue

        command = json.loads(payload)
        if not check_fresh(command, seen_nonces):
            print("Rejected command: stale or replayed")
            continue

        request = command["request"]

        print(f"Received request: {request}")

        if request == "report":
            send_reply(client_socket, rsa_private_key, {"reading": random.randint(0, 10000)}, dh_key_gen, permanent_server_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
        elif request == "stopservice":
            service_on = False
            send_reply(client_socket, rsa_private_key, {"status": "Service stopped"}, dh_key_gen, permanent_server_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
        elif request == "startservice":
            service_on = True
            send_reply(client_socket, rsa_private_key, {"status": "Service started"}, dh_key_gen, permanent_server_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
        else:
            send_reply(client_socket, rsa_private_key, {"status": "Unknown request"}, dh_key_gen, permanent_server_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))

    client_socket.close()

if __name__ == "__main__":
    run_client()
