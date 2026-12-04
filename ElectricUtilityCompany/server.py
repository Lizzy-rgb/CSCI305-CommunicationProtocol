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
import time
import json
import base64
import os
import select
from cryptography.hazmat.primitives.asymmetric import rsa, padding, dh
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, ParameterFormat, load_der_public_key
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
#     private_key: The DH private key of the server
#     peer_raw_dh_public_key: The DH public key of the client in raw bytes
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

# ============================================================================
# This function rejects messages whose timestamp is outside the freshness
# window or whose nonce was already seen. Accepted nonces are recorded and
# expired ones are pruned.
#
# Inputs:
#     message: The verified payload dictionary, with timestamp and nonce
#     seen_nonces: Accepted nonces mapped to their timestamps
# Returns:
#     True if the message is fresh, False otherwise
# ============================================================================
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
# This function transmits a string to the client, encrypted with AESGCM and DH
# ephemeral keys. Message is length-prefixed (4-byte big-endian).
#
# Inputs:
#     connection: The object representing the connection to the client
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
# This function reads exactly n bytes from a socket.
#
# Inputs:
#     connection: The object representing the connection to the client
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

# ============================================================================
# This function transmits a dictionary representing a JSON object as a string 
# to the client. This function is NOT inherently secure.
#
# Inputs:
#     connection: The object representing the connection to the client
#     dictionary: the Python dictionary to be converted and sent.
# ============================================================================
def send_JSON(connection: socket, dictionary: dict):
    send_string(connection, json.dumps(dictionary))

# ============================================================================
# This function transmits a dictionary representing a JSON object as a string 
# to the client, encrypted using AESGCM and DH Ephmeral Keys.
#
# Inputs:
#     connection: The object representing the connection to the client
#     dictionary: the Python dictionary to be converted and sent.
#     keygen: The common Diffie-Hellman Parameters object to be used for
#             ephemeral key generation
# ============================================================================
def send_encrypted_JSON(connection: socket, dictionary: dict, keygen: dh.DHParameters, reciver_public_key: bytes):
    send_encrypted_string(connection, json.dumps(dictionary), keygen, reciver_public_key)

# ============================================================================
# This function sends a command signed with the server's RSA private key.
# The signature covers the exact serialized payload string, so the receiver
# verifies the same bytes that were signed. A timestamp and random nonce are
# added to the payload for replay protection.
#
# Inputs:
#     connection: The object representing the connection to the client
#     private_key: The server's RSA private key
#     command: The command dictionary to be signed and sent
# ============================================================================
def send_command(connection: socket, private_key, command: dict, keygen: dh.DHParameters, reciver_public_key: bytes):
    payload = json.dumps({
        **command,
        "timestamp": time.time(),
        "nonce": base64.b64encode(os.urandom(16)).decode('utf-8')
    })
    signature = rsa_sign(private_key, payload.encode('utf-8'))
    send_encrypted_JSON(connection, {
        "type": "command",
        "payload": payload,
        "sig": base64.b64encode(signature).decode('utf-8')
    }, keygen, reciver_public_key)

# ============================================================================
# This function receives a length-prefixed string transmitted over a socket
# conection
#
# Inputs:
#     connection: The object representing the connection to the client
# Returns:
#     The transmision as a string
# ============================================================================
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

# ============================================================================
# This function receives a string representing a JSON Object transmitted over 
# a socket conection
#
# Inputs:
#     connection: The object representing the connection to the client
# Returns:
#     The transmision as a dictionary
# ============================================================================
def receive_JSON(connection: socket) -> dict:
    return json.loads(receive_string(connection))


def receive_encrypted_JSON(connection: socket, keygen: dh.DHParameters, reciever_private_key: bytes) -> dict:
    return json.loads(recieve_encrypted_string(connection, keygen, reciever_private_key))

# ============================================================================
# This function receives an encrypted reply from the meter, verifies its RSA
# signature over the payload string, and checks the payload for freshness.
#
# Inputs:
#     connection: The object representing the connection to the client
#     keygen: The common Diffie-Hellman Parameters object
#     reciever_private_key: The server's DH private key
#     sender_public_key: The meter's RSA public key
#     seen_nonces: Nonces of replies already accepted
# Returns:
#     The reply payload as a dictionary, or None if decryption, signature
#     verification, or the freshness check fails
# ============================================================================
def receive_reply(connection: socket, keygen: dh.DHParameters, reciever_private_key, sender_public_key, seen_nonces: dict) -> dict:
    try:
        message = receive_encrypted_JSON(connection, keygen, reciever_private_key)
    except InvalidTag:
        return None
    payload = message["payload"].encode('utf-8')
    if not rsa_verify(sender_public_key, payload, base64.b64decode(message["sig"])):
        return None
    reply = json.loads(payload)
    if not check_fresh(reply, seen_nonces):
        return None
    return reply

# ================================================================
# This is the main entry point of the server's operations
#
# Use the following function to send a message to the client:
#     connection.sendall()
#
# Use the following function to receive a message from the client:
#     connection.recv()
#
# ================================================================
def run_server():
    # Setup network socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(('127.0.0.1', 8080))
    server_socket.listen(1)
    print("Server is listening on port 8080 ... Press Ctrl+C to stop.")

    connection = None
    addr = None

    try:
        while True:
            # Check if server is ready to be read. Timeout is 1 second
            ready_for_reading, ready_for_writing, exceptional_condition = select.select([server_socket], [], [], 1.0)

            if server_socket in ready_for_reading:
                connection, addr = server_socket.accept()
                print(f"Connection accepted from {addr}")
                break

        # Your code is here

        # Key Exchange
        # Needs implementation

        # Server's RSA identity keypair, regenerated each run
        rsa_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        rsa_public_key = rsa_private_key.public_key()

        # Swap RSA public keys (DER, base64): server sends first, then receives the meter's
        der = rsa_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        send_JSON(connection, {"type": "rsa_key", "key": base64.b64encode(der).decode('utf-8')})
        meter_rsa_public_key = load_der_public_key(base64.b64decode(receive_JSON(connection)["key"]))

        # Diffie-Hellman Parameters from the predefined RFC 3526 group
        dh_key_gen = dh.DHParameterNumbers(known_p, known_g).parameters()

        # Send KeyGen, signed with the server's RSA key
        der = dh_key_gen.parameter_bytes(Encoding.DER, ParameterFormat.PKCS3)
        send_JSON(connection, {
            "type": "dh_keygen",
            "param": base64.b64encode(der).decode('utf-8'),
            "sig": base64.b64encode(rsa_sign(rsa_private_key, der)).decode('utf-8')
        })

        # Generate Diffie-Hellman Keypair
        permanent_server_dh_private_key = dh_key_gen.generate_private_key()
        permanent_server_dh_public_key = permanent_server_dh_private_key.public_key()

        # Swap DH public keys (DER, base64): server sends first, then receives the meter's
        # Each DH public key is signed with its sender's RSA key
        der = permanent_server_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        send_JSON(connection, {
            "type": "dh_key",
            "key": base64.b64encode(der).decode('utf-8'),
            "sig": base64.b64encode(rsa_sign(rsa_private_key, der)).decode('utf-8')
        })
        message = receive_JSON(connection)
        der = base64.b64decode(message["key"])
        if not rsa_verify(meter_rsa_public_key, der, base64.b64decode(message["sig"])):
            print("Rejected meter DH key: invalid signature")
            return
        permanent_client_dh_public_key = load_der_public_key(der)

        # Each command and its result, oldest first
        history = [f"Connection accepted from {addr}"]
        seen_reply_nonces = {}
        latest = history[-1]

        while True:
            # Clear the terminal and scrollback, then display the commands and the latest result
            print("\033[3J\033[2J\033[H", end="")
            print("**** Main Menu ****")
            print("1. GET READING")
            print("2. SHUTDOWN")
            print("3. START SERVICE")
            print("4. VIEW HISTORY")
            print("5. Exit")
            print(f"\nLatest: {latest}")

            # Get the controller's input
            choice = input("Select an option (1-5): ").strip()

            if choice == "1":                
                transmission = {
                    "request": "report"
                }

                send_command(connection, rsa_private_key, transmission, dh_key_gen, permanent_client_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))

                readings = receive_reply(connection, dh_key_gen, permanent_server_dh_private_key, meter_rsa_public_key, seen_reply_nonces)
                if readings is None:
                    latest = "GET READING: rejected reply"
                else:
                    r_time = time.gmtime(readings["timestamp"])
                    latest = f'GET READING: {readings["reading"]} Watts as of {r_time[3]}:{r_time[4]}:{r_time[5]} {r_time[1]}-{r_time[2]}-{r_time[0]} UTC'
                history.append(latest)
            elif choice == "2":
                transmission = {
                    "request": "stopservice"
                }

                send_command(connection, rsa_private_key, transmission, dh_key_gen, permanent_client_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))

                reply = receive_reply(connection, dh_key_gen, permanent_server_dh_private_key, meter_rsa_public_key, seen_reply_nonces)
                latest = f"SHUTDOWN: {reply['status'] if reply else 'rejected reply'}"
                history.append(latest)
            elif choice == "3":
                transmission = {
                    "request": "startservice"
                }

                send_command(connection, rsa_private_key, transmission, dh_key_gen, permanent_client_dh_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))

                reply = receive_reply(connection, dh_key_gen, permanent_server_dh_private_key, meter_rsa_public_key, seen_reply_nonces)
                latest = f"START SERVICE: {reply['status'] if reply else 'rejected reply'}"
                history.append(latest)
            elif choice == "4":
                print("\033[3J\033[2J\033[H", end="")
                print("**** History ****")
                print("\n".join(history))
                input("\nPress Enter to return to the menu.")
            elif choice == "5":
                print("Exiting program.")
                break
            else:
                latest = f"Invalid choice: {choice}"

    except KeyboardInterrupt:
        print("Server is shutting down")
    finally:
        if connection:
            connection.close()
        server_socket.close()
        print("Socket is closed")

if __name__ == "__main__":
    run_server()
