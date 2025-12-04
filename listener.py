import socket
import base64
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES, ChaCha20
from Crypto.Random import get_random_bytes

HOST = '0.0.0.0'
PORT = 4444
MAX_COMMANDS_BEFORE_SWITCH = 10

def generate_rsa_keypair():
    key = RSA.generate(2048)
    return key.export_key(), key.publickey().export_key()

def rsa_decrypt(private_key_pem, ciphertext_b64):
    private_key = RSA.import_key(private_key_pem)
    cipher_rsa = PKCS1_OAEP.new(private_key)
    ciphertext = base64.b64decode(ciphertext_b64)
    return cipher_rsa.decrypt(ciphertext)

def encrypt_aes(key, iv, plaintext):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    data = plaintext.encode('utf-8')
    pad_len = 16 - len(data) % 16
    data += bytes([pad_len]) * pad_len
    return base64.b64encode(cipher.encrypt(data)).decode()

def decrypt_aes(key, iv, ciphertext_b64):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded = cipher.decrypt(base64.b64decode(ciphertext_b64))
    return padded[:-padded[-1]].decode()

def encrypt_chacha(key, nonce, plaintext):
    cipher = ChaCha20.new(key=key, nonce=nonce)
    return base64.b64encode(cipher.encrypt(plaintext.encode())).decode()

def decrypt_chacha(key, nonce, ciphertext_b64):
    cipher = ChaCha20.new(key=key, nonce=nonce)
    return cipher.decrypt(base64.b64decode(ciphertext_b64)).decode()

def main():
    private_key, public_key = generate_rsa_keypair()
    print("[*] RSA keypair generated.")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(1)
        print(f"[*] Listening on {HOST}:{PORT} ...")
        conn, addr = s.accept()
        with conn:
            print(f"[*] Connection from {addr}")
            conn.sendall(public_key + b'\n')

            # Receive encrypted AES key+IV
            encrypted_key_iv = conn.recv(2048).decode().strip()
            aes_key_iv = rsa_decrypt(private_key, encrypted_key_iv)
            aes_key = aes_key_iv[:16]
            aes_iv = aes_key_iv[16:32]

            print("[*] AES key and IV received.")

            # Set initial encryption to AES
            encrypt_func = lambda msg: encrypt_aes(aes_key, aes_iv, msg)
            decrypt_func = lambda msg: decrypt_aes(aes_key, aes_iv, msg)
            current_algo = "AES"

            command_count = 0

            while True:
                cmd = input(">>> ")
                if cmd.strip().lower() in ['exit', 'quit']:
                    print("[*] Closing connection.")
                    break

                encrypted_cmd = encrypt_func(cmd)
                conn.sendall((encrypted_cmd + '\n').encode())

                command_count += 1

                # Switch key after every 10 commands (symmetric with client)
                if command_count % MAX_COMMANDS_BEFORE_SWITCH == 0:
                    if current_algo == "ChaCha":
                        encrypt_func = lambda msg: encrypt_aes(aes_key, aes_iv, msg)
                        decrypt_func = lambda msg: decrypt_aes(aes_key, aes_iv, msg)
                        current_algo = "AES"
                        print("[*] Switched to AES-CBC.")
                        continue
                    
                    print("[*] Awaiting ChaCha20 key+nonce from client...")

                    # Expect new RSA-encrypted key/nonce payload from client
                    encrypted_key_nonce_b64 = b''
                    while not encrypted_key_nonce_b64.endswith(b'\n'):
                        chunk = conn.recv(1024)
                        if not chunk:
                            print("[!] Client disconnected during key switch.")
                            return
                        encrypted_key_nonce_b64 += chunk

                    encrypted_key_nonce_b64 = encrypted_key_nonce_b64.strip()
                    decrypted = rsa_decrypt(private_key, encrypted_key_nonce_b64.decode())

                    chacha_key = decrypted[:32]
                    chacha_nonce = decrypted[32:40]

                    encrypt_func = lambda msg: encrypt_chacha(chacha_key, chacha_nonce, msg)
                    decrypt_func = lambda msg: decrypt_chacha(chacha_key, chacha_nonce, msg)
                    current_algo = "ChaCha"
                    print("[*] Switched to ChaCha20.")
                    continue

                encrypted_resp_b64 = b''
                while not encrypted_resp_b64.endswith(b'\n'):
                    chunk = conn.recv(8192)
                    if not chunk:
                        print("[*] Client disconnected.")
                        return
                    encrypted_resp_b64 += chunk

                encrypted_resp_b64 = encrypted_resp_b64.strip().decode()

                # Decrypt response
                try:
                    response = decrypt_func(encrypted_resp_b64)
                except Exception as e:
                    print(f"[!] Decryption error: {e}")
                    break

                print(response)

                
if __name__ == "__main__":
    main()
