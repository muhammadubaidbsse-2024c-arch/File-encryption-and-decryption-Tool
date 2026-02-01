import os
import base64
import io
from flask import Flask, render_template, request, send_file
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

app = Flask(__name__)

# Use a temporary folder that doesn't conflict with OneDrive if possible
UPLOAD_FOLDER = 'temp_vault'
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

def derive_key(password: str, salt: bytes):
    """Generates a secure key from a password using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/process', methods=['POST'])
def process():
    file = request.files.get('file')
    password = request.form.get('password')
    mode = request.form.get('mode')

    if not file or not password:
        return "Missing data", 400

    # Read the data into memory to avoid file-locking issues on Windows/OneDrive
    file_bytes = file.read()
    
    try:
        if mode == 'encrypt':
            # 1. Generate a new Salt
            salt = os.urandom(16)
            key = derive_key(password, salt)
            fernet = Fernet(key)
            
            # 2. Encrypt the data
            encrypted_content = fernet.encrypt(file_bytes)
            
            # 3. Combine SALT + ENCRYPTED DATA
            # This ensures the salt is always attached to the file
            final_data = salt + encrypted_content
            output_name = file.filename + ".locked"
        
        else: # Decrypt mode
            # 1. Extract the 16-byte salt from the very beginning
            salt = file_bytes[:16]
            actual_ciphertext = file_bytes[16:]
            
            # 2. Derive the exact same key using that salt
            key = derive_key(password, salt)
            fernet = Fernet(key)
            
            # 3. Decrypt
            final_data = fernet.decrypt(actual_ciphertext)
            output_name = file.filename.replace(".locked", "")

        # Send the file directly from memory (BytesIO) 
        # This is the safest way to avoid 'File Not Found' errors
        return send_file(
            io.BytesIO(final_data),
            as_attachment=True,
            download_name=output_name,
            mimetype='application/octet-stream'
        )

    except Exception as e:
        print(f"Error details: {e}")
        return f"❌ Operation Failed: Check your password. (Error: {str(e)})", 403

if __name__ == '__main__':
    app.run(debug=True, port=5000)