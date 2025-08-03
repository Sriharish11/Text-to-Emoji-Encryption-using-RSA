from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import rsa
import base64
import re
import os
from io import StringIO
from werkzeug.utils import secure_filename
import logging
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from blockchain import Blockchain
import json
import datetime
import uuid  # Add this at the top with other imports

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})  # Enable CORS for all routes and origins

# Initialize blockchain
blockchain = Blockchain(difficulty=4)

# =============================================
# Configuration
# =============================================
MAX_MESSAGE_LENGTH = 1000  # characters
ALLOWED_EXTENSIONS = {'pem', 'key'}
RSA_KEY_SIZE = 2048  # Set RSA key size to 2048 bits

# List of emojis to use for encoding
EMOJIS = ['😀', '😃', '😄', '😁', '😆', '😅', '😂', '🤣', '😊', '😇', 
          '🙂', '🙃', '😉', '😌', '😍', '🥰', '😘', '😗', '😙', '😚',
          '😋', '😛', '😝', '😜', '🤪', '🤨', '🧐', '🤓', '😎', '🤩',
          '🥳', '😏', '😒', '😞', '😔', '😟', '😕', '🙁', '☹️', '😣',
          '😖', '😫', '😩', '🥺', '😢', '😭', '😤', '😠', '😡', '🤬',
          '🤯', '😳', '🥵', '🥶', '😱', '😨', '😰', '😥', '😓', '🤗',
          '🤔', '🤭', '🤫', '🤥', '😶', '😐', '😑', '😬', '🙄', '😯',
          '😦', '😧', '😮', '😲', '🥱', '😴', '🤤', '😪', '😵', '🤐',
          '🥴', '🤢', '🤮', '🤧', '😷', '🤒', '🤕', '🤑', '🤠', '💩']

# Dictionary to store keys and their associated messages
KEY_STORAGE_FILE = 'stored_keys.json'
MESSAGE_STORAGE_FILE = 'stored_messages.json'

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('app.log'),
        logging.StreamHandler()
    ]
)

# =============================================
# Helper Functions
# =============================================

def generate_key_pair():
    """Generate a new RSA key pair with 2048 bits"""
    try:
        # Generate key pair
        public_key, private_key = rsa.newkeys(RSA_KEY_SIZE)
        # Convert to PEM format
        private_pem = private_key.save_pkcs1().decode()
        public_pem = public_key.save_pkcs1().decode()
        return private_pem, public_pem
    except Exception as e:
        logging.error(f"Key generation error: {str(e)}")
        raise

def validate_rsa_key(key_str, is_private=False):
    """Validate RSA key format and type"""
    try:
        if not key_str or not isinstance(key_str, str):
            return False, "Key is empty or not a string"
            
        # Clean up the key string
        key_str = key_str.strip()
        
        # For private key, be more lenient with the format
        if is_private:
            try:
                # Try to load the key directly
                rsa.PrivateKey.load_pkcs1(key_str.encode())
                return True, "Key is valid"
            except:
                try:
                    # Remove any whitespace and newlines
                    key_content = ''.join(key_str.split())
                    # Try to load the key
                    rsa.PrivateKey.load_pkcs1(key_content.encode())
                    return True, "Key is valid"
                except:
                    return False, "Invalid private key format"
        else:
            # For public key, maintain strict validation
            if not key_str.startswith("-----BEGIN RSA PUBLIC KEY-----"):
                return False, "Public key must start with '-----BEGIN RSA PUBLIC KEY-----'"
            if not key_str.endswith("-----END RSA PUBLIC KEY-----"):
                return False, "Public key must end with '-----END RSA PUBLIC KEY-----'"
            
            try:
                rsa.PublicKey.load_pkcs1(key_str.encode())
                return True, "Key is valid"
            except Exception as e:
                return False, f"Invalid public key format: {str(e)}"
            
    except Exception as e:
        logging.error(f"Key validation error: {str(e)}")
        return False, f"Key validation error: {str(e)}"

def text_to_emojis(text):
    """Convert text to emoji sequence"""
    # Convert text to bytes
    text_bytes = text.encode('utf-8')
    # Convert bytes to base64
    b64_bytes = base64.b64encode(text_bytes)
    # Convert base64 bytes to string
    b64_str = b64_bytes.decode('utf-8')
    # Map each character to an emoji
    return ''.join([EMOJIS[ord(c) % len(EMOJIS)] for c in b64_str])

def emojis_to_text(emojis):
    """Convert emoji sequence back to text"""
    # Map emojis back to characters
    b64_str = ''.join([chr(EMOJIS.index(e) + 32) for e in emojis if e in EMOJIS])
    # Add padding if needed
    padding = len(b64_str) % 4
    if padding:
        b64_str += '=' * (4 - padding)
    # Convert base64 string to bytes
    try:
        b64_bytes = base64.b64decode(b64_str)
        # Convert bytes to text
        return b64_bytes.decode('utf-8')
    except Exception as e:
        raise ValueError(f"Invalid base64-encoded string: {str(e)}")

def sanitize_input(text, max_length):
    """Sanitize and validate user input"""
    if not isinstance(text, str):
        return None
    text = text.strip()
    if not text or len(text) > max_length:
        return None
    return text

def validate_key_pair(public_key_str, private_key_str):
    """Validate that the public and private keys form a valid pair"""
    try:
        # Clean up the keys
        public_key_str = public_key_str.strip()
        private_key_str = private_key_str.strip()
        
        # Load the keys
        try:
            pub_key = rsa.PublicKey.load_pkcs1(public_key_str.encode())
            priv_key = rsa.PrivateKey.load_pkcs1(private_key_str.encode())
        except Exception as e:
            return False, f"Failed to load keys: {str(e)}"
        
        # Verify they are a pair by checking their modulus (n)
        if pub_key.n != priv_key.n:
            return False, "Keys do not form a valid pair"
        
        # Test encryption/decryption with a small message
        test_message = "test"
        try:
            encrypted = rsa.encrypt(test_message.encode(), pub_key)
            decrypted = rsa.decrypt(encrypted, priv_key).decode()
            if decrypted != test_message:
                return False, "Key pair validation failed"
        except Exception as e:
            return False, f"Key pair test failed: {str(e)}"
        
        return True, "Keys are valid and form a pair"
    except Exception as e:
        return False, f"Key validation error: {str(e)}"

def load_stored_keys():
    """Load stored keys and messages from file"""
    if os.path.exists(KEY_STORAGE_FILE):
        try:
            with open(KEY_STORAGE_FILE, 'r') as f:
                return json.load(f)
        except:
            return {}
    return {}

def save_keys(public_key, private_key, encrypted_message):
    """Save keys and encrypted message to storage"""
    keys = load_stored_keys()
    key_id = get_key_id(public_key)
    keys[key_id] = {
        'public_key': public_key,
        'private_key': private_key,
        'encrypted_message': encrypted_message
    }
    with open(KEY_STORAGE_FILE, 'w') as f:
        json.dump(keys, f)

def load_stored_messages():
    """Load stored messages from file"""
    if os.path.exists(MESSAGE_STORAGE_FILE):
        try:
            with open(MESSAGE_STORAGE_FILE, 'r') as f:
                return json.load(f)
        except:
            return {}
    return {}

def get_key_id(key_str):
    """Generate a consistent key ID from a key string"""
    # Remove header, footer, and whitespace
    key_content = key_str.replace('-----BEGIN RSA PUBLIC KEY-----', '')
    key_content = key_content.replace('-----END RSA PUBLIC KEY-----', '')
    key_content = key_content.replace('-----BEGIN RSA PRIVATE KEY-----', '')
    key_content = key_content.replace('-----END RSA PRIVATE KEY-----', '')
    key_content = ''.join(key_content.split())
    
    # Use the first 32 characters of the actual key content
    return key_content[:32]

def generate_encryption_id():
    """Generate a unique encryption ID"""
    return str(uuid.uuid4())[:8]  # Use first 8 characters of UUID for simplicity

def save_message(public_key, encrypted_message, original_message=None):
    """Save encrypted message to storage"""
    messages = load_stored_messages()
    key_id = get_key_id(public_key)
    timestamp = datetime.datetime.now().isoformat()
    encryption_id = generate_encryption_id()
    
    logging.info(f"Saving message for key_id: {key_id}")
    logging.info(f"Generated encryption_id: {encryption_id}")
    logging.info(f"Encrypted message: {encrypted_message[:50]}...")  # Log first 50 chars
    
    if key_id not in messages:
        messages[key_id] = []
        
    messages[key_id].append({
        'encrypted_message': encrypted_message,
        'original_message': original_message,
        'timestamp': timestamp,
        'encryption_id': encryption_id
    })
    
    with open(MESSAGE_STORAGE_FILE, 'w') as f:
        json.dump(messages, f)
    
    logging.info(f"Message saved successfully. Total messages for key: {len(messages[key_id])}")
    return encryption_id

def get_stored_messages(public_key):
    """Get all stored messages for a given public key"""
    messages = load_stored_messages()
    key_id = public_key[:32]
    return messages.get(key_id, [])

def verify_message_storage():
    """Verify the message storage file and its contents"""
    try:
        if not os.path.exists(MESSAGE_STORAGE_FILE):
            logging.warning(f"Message storage file {MESSAGE_STORAGE_FILE} does not exist")
            return False, "Message storage file does not exist"
            
        messages = load_stored_messages()
        if not messages:
            logging.warning("No messages found in storage")
            return False, "No messages found in storage"
            
        total_messages = sum(len(msgs) for msgs in messages.values())
        logging.info(f"Found {total_messages} total messages in storage")
        return True, f"Found {total_messages} messages in storage"
    except Exception as e:
        logging.error(f"Error verifying message storage: {str(e)}")
        return False, str(e)

def clear_storage():
    """Clear all stored keys and messages"""
    try:
        # Clear stored keys
        if os.path.exists(KEY_STORAGE_FILE):
            with open(KEY_STORAGE_FILE, 'w') as f:
                json.dump({}, f)
            logging.info("Cleared stored keys")
        
        # Clear stored messages
        if os.path.exists(MESSAGE_STORAGE_FILE):
            with open(MESSAGE_STORAGE_FILE, 'w') as f:
                json.dump({}, f)
            logging.info("Cleared stored messages")
        
        return True, "Storage cleared successfully"
    except Exception as e:
        logging.error(f"Error clearing storage: {str(e)}")
        return False, str(e)

# =============================================
# Routes
# =============================================

@app.route('/')
def home():
    """Render the main interface"""
    return render_template('index.html')

@app.route('/encrypt')
def encrypt_page():
    """Render the encryption page"""
    return render_template('encrypt.html')

@app.route('/decrypt')
def decrypt_page():
    """Render the decryption page"""
    return render_template('decrypt.html')

@app.route('/encrypt', methods=['GET', 'POST'])
def encrypt():
    if request.method == 'POST':
        try:
            message = request.form['message']
            public_key_str = request.form['public_key']
            private_key_str = request.form['private_key']
            
            logging.info("Starting encryption process...")
            logging.info(f"Message length: {len(message)}")
            logging.info(f"Public key (first 50 chars): {public_key_str[:50]}...")
            
            # Load the public key
            public_key = rsa.PublicKey.load_pkcs1(public_key_str.encode())
            
            # Encrypt the message
            encrypted = rsa.encrypt(message.encode(), public_key)
            
            # Convert to base64
            encrypted_b64 = base64.b64encode(encrypted).decode()
            
            # Convert to emojis
            emoji_message = text_to_emojis(encrypted_b64)
            
            logging.info(f"Generated emoji message (first 50 chars): {emoji_message[:50]}...")
            
            # Store the keys and encrypted message
            save_keys(public_key_str, private_key_str, emoji_message)
            
            # Save the message with original text and get encryption ID
            encryption_id = save_message(public_key_str, emoji_message, message)
            
            # Verify the message was saved
            stored_messages = load_stored_messages()
            key_id = get_key_id(public_key_str)
            messages_for_key = stored_messages.get(key_id, [])
            logging.info(f"Verified storage - Found {len(messages_for_key)} messages for key {key_id}")
            
            return jsonify({
                'encrypted_text': emoji_message,
                'encryption_id': encryption_id,
                'blockchain_status': 'Message stored successfully',
                'balance': blockchain.get_balance(key_id)
            })
            
        except Exception as e:
            logging.error(f"Encryption error: {str(e)}")
            return jsonify({'error': str(e)}), 400
            
    return render_template('encrypt.html')

@app.route('/decrypt', methods=['GET', 'POST'])
def decrypt():
    if request.method == 'POST':
        try:
            logging.info("=== Starting Decrypt Process ===")
            logging.info(f"Request form data: {dict(request.form)}")
            
            # Clean the emoji message by removing any extra whitespace and newlines
            emoji_message = request.form['encrypted_text'].strip().replace('\n', '').replace('\r', '')
            encryption_id = request.form.get('encryption_id', '').strip()
            public_key_str = request.form.get('public_key', '').strip()
            
            if not encryption_id:
                return jsonify({
                    'error': 'Encryption ID is required.',
                    'details': {
                        'message': 'Please provide the encryption ID that was generated during encryption.'
                    }
                }), 400
            
            if not public_key_str:
                return jsonify({
                    'error': 'Public key is required.',
                    'details': {
                        'message': 'Please provide the public key used for encryption.'
                    }
                }), 400
            
            logging.info("=== Message Details ===")
            logging.info(f"Input emoji message length: {len(emoji_message)}")
            logging.info(f"Input emoji message (first 50 chars): {emoji_message[:50]}...")
            logging.info(f"Encryption ID: {encryption_id}")
            logging.info(f"Public key length: {len(public_key_str)}")
            logging.info(f"Public key (first 50 chars): {public_key_str[:50]}...")
            
            # Load stored messages
            stored_messages = load_stored_messages()
            key_id = get_key_id(public_key_str)
            
            logging.info("=== Storage Details ===")
            logging.info(f"Generated key_id: {key_id}")
            logging.info(f"Number of keys in storage: {len(stored_messages)}")
            logging.info(f"All available key_ids in storage: {list(stored_messages.keys())}")
            
            # Find matching message in stored messages
            matching_message = None
            messages_for_key = stored_messages.get(key_id, [])
            logging.info(f"Found {len(messages_for_key)} messages for this key")
            
            # Find message with matching encryption ID
            for msg in messages_for_key:
                if msg.get('encryption_id') == encryption_id and msg['encrypted_message'] == emoji_message:
                    matching_message = msg
                    logging.info("=== Found Matching Message! ===")
                    break
            
            if matching_message:
                logging.info("=== Decryption Successful ===")
                return jsonify({
                    'decrypted_text': matching_message['original_message']
                })
            else:
                logging.warning("=== No Matching Message Found ===")
                logging.warning(f"Key ID: {key_id}")
                logging.warning(f"Encryption ID: {encryption_id}")
                logging.warning(f"Total messages for this key: {len(messages_for_key)}")
                logging.warning(f"Input message length: {len(emoji_message)}")
                
                return jsonify({
                    'error': 'Message not found. Please check your encryption ID and public key.',
                    'details': {
                        'key_id': key_id,
                        'encryption_id': encryption_id,
                        'total_messages': len(messages_for_key),
                        'input_length': len(emoji_message)
                    }
                }), 400
            
        except Exception as e:
            logging.error(f"=== Decryption Error ===")
            logging.error(f"Error type: {type(e).__name__}")
            logging.error(f"Error message: {str(e)}")
            return jsonify({'error': str(e)}), 400
            
    return render_template('decrypt.html')

@app.route('/validate_keys', methods=['POST'])
def validate_keys():
    """Validate that the public and private keys form a valid pair"""
    try:
        data = request.json
        if not data:
            return jsonify({'valid': False, 'error': 'No data provided'}), 400
            
        public_key = data.get('public_key')
        private_key = data.get('private_key')
        
        if not public_key or not private_key:
            return jsonify({'valid': False, 'error': 'Both public and private keys are required'}), 400
            
        # Clean up the keys
        public_key = public_key.strip()
        private_key = private_key.strip()
        
        # Validate the key pair
        is_valid, message = validate_key_pair(public_key, private_key)
        
        return jsonify({
            'valid': is_valid,
            'error': None if is_valid else message
        })
        
    except Exception as e:
        logging.error(f"Key validation error: {str(e)}")
        return jsonify({'valid': False, 'error': str(e)}), 500

@app.route('/check_storage', methods=['GET'])
def check_storage():
    """Check the status of message storage"""
    try:
        is_valid, message = verify_message_storage()
        return jsonify({
            'status': 'success' if is_valid else 'error',
            'message': message
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/clear_storage', methods=['POST'])
def clear_storage_route():
    """Route to clear all stored data"""
    try:
        success, message = clear_storage()
        if success:
            return jsonify({
                'status': 'success',
                'message': message
            })
        else:
            return jsonify({
                'status': 'error',
                'message': message
            }), 500
    except Exception as e:
        logging.error(f"Error in clear_storage_route: {str(e)}")
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

# =============================================
# Blockchain Routes
# =============================================

@app.route('/blockchain/mine', methods=['POST'])
def mine_block():
    """Mine a new block with pending transactions"""
    try:
        data = request.json
        if not data or 'miner_address' not in data:
            return jsonify({'error': 'Miner address is required'}), 400

        miner_address = data['miner_address']
        blockchain.mine_pending_transactions(miner_address)
        
        return jsonify({
            'message': 'New block mined successfully',
            'block': blockchain.get_latest_block().__dict__
        })
    except Exception as e:
        logging.error(f"Mining error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/blockchain/transactions/new', methods=['POST'])
def new_transaction():
    """Add a new transaction to the blockchain"""
    try:
        data = request.json
        required_fields = ['sender', 'recipient', 'amount']
        
        if not all(field in data for field in required_fields):
            return jsonify({'error': 'Missing required fields'}), 400
            
        blockchain.add_transaction(
            data['sender'],
            data['recipient'],
            float(data['amount'])
        )
        
        return jsonify({
            'message': 'Transaction added to pending transactions',
            'transaction': {
                'sender': data['sender'],
                'recipient': data['recipient'],
                'amount': float(data['amount'])
            }
        })
    except Exception as e:
        logging.error(f"Transaction error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/blockchain/chain', methods=['GET'])
def get_chain():
    """Get the full blockchain"""
    return jsonify({
        'chain': blockchain.to_dict(),
        'length': len(blockchain.chain)
    })

@app.route('/blockchain/balance/<address>', methods=['GET'])
def get_balance(address):
    """Get the balance of an address"""
    try:
        balance = blockchain.get_balance(address)
        return jsonify({
            'address': address,
            'balance': balance
        })
    except Exception as e:
        logging.error(f"Balance check error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/blockchain/validate', methods=['GET'])
def validate_chain():
    """Validate the entire blockchain"""
    is_valid = blockchain.is_chain_valid()
    return jsonify({
        'is_valid': is_valid,
        'message': 'Blockchain is valid' if is_valid else 'Blockchain is invalid'
    })

# =============================================
# Error Handlers
# =============================================

@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(500)
def server_error(e):
    logging.error(f"Server error: {str(e)}")
    return jsonify({'error': 'Internal server error'}), 500

# =============================================
# Main Application
# =============================================

if __name__ == '__main__':
    # Ensure the user_keys directory exists
    os.makedirs('user_keys', exist_ok=True)
    
    # Verify message storage on startup
    is_valid, message = verify_message_storage()
    logging.info(f"Message storage verification: {message}")
    
    # Load blockchain from file if it exists
    blockchain_file = 'blockchain.json'
    if os.path.exists(blockchain_file):
        try:
            with open(blockchain_file, 'r') as f:
                chain_data = json.load(f)
                blockchain = Blockchain.from_dict(chain_data)
        except Exception as e:
            logging.error(f"Error loading blockchain: {str(e)}")
    
    # Start the Flask application
    app.run(host='127.0.0.1', port=5000, debug=True)