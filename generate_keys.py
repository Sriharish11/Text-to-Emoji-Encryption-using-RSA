import rsa
import base64
import os
from app import generate_key_pair, validate_key_pair, text_to_emojis, emojis_to_text

def generate_and_test_keys():
    print("Generating 2048-bit RSA key pair...")
    
    # Generate key pair
    private_key, public_key = generate_key_pair()
    
    # Save keys to files
    os.makedirs('user_keys', exist_ok=True)
    
    with open('user_keys/private_key.pem', 'w') as f:
        f.write(private_key)
    
    with open('user_keys/public_key.pem', 'w') as f:
        f.write(public_key)
    
    print("\nKeys generated and saved to user_keys directory:")
    print("- private_key.pem")
    print("- public_key.pem")
    
    # Test key validation
    print("\nValidating key pair...")
    is_valid, message = validate_key_pair(public_key, private_key)
    print(f"Key pair validation: {message}")
    
    # Test encryption/decryption
    print("\nTesting encryption/decryption...")
    test_message = "Hello, this is a test message!"
    
    # Encrypt
    public_key_obj = rsa.PublicKey.load_pkcs1(public_key.encode())
    encrypted = rsa.encrypt(test_message.encode(), public_key_obj)
    encrypted_b64 = base64.b64encode(encrypted).decode()
    emoji_message = text_to_emojis(encrypted_b64)
    
    print(f"\nOriginal message: {test_message}")
    print(f"Encrypted (base64): {encrypted_b64}")
    print(f"Encrypted (emojis): {emoji_message}")
    
    # Decrypt
    private_key_obj = rsa.PrivateKey.load_pkcs1(private_key.encode())
    decrypted_b64 = emojis_to_text(emoji_message)
    decrypted = rsa.decrypt(base64.b64decode(decrypted_b64), private_key_obj).decode()
    
    print(f"\nDecrypted message: {decrypted}")
    print(f"Decryption successful: {decrypted == test_message}")
    
    # Print key information
    print("\nKey Information:")
    print(f"Public Key (first 100 chars): {public_key[:100]}...")
    print(f"Private Key (first 100 chars): {private_key[:100]}...")
    
    return private_key, public_key

if __name__ == "__main__":
    generate_and_test_keys() 