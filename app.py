import os
import json
import tempfile
import time
import logging
from pathlib import Path
from flask import Flask, request, render_template, send_file, redirect, url_for, flash
from werkzeug.utils import secure_filename
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

# -----------------------
# Configuration
# -----------------------
app = Flask(__name__)
app.secret_key = os.urandom(24)
BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / 'uploads'
UPLOAD_FOLDER.mkdir(exist_ok=True)
KEY_STORE_FILE = BASE_DIR / 'key_store.json'

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("secure-file-app")

# -----------------------
# Key store load / save
# -----------------------
def load_key_store():
    if not KEY_STORE_FILE.exists():
        return {}
    try:
        with KEY_STORE_FILE.open('r', encoding='utf-8') as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError) as e:
        logger.error("Failed to load key store: %s", e)
        return {}

def save_key_store(store: dict):
    tmp = KEY_STORE_FILE.with_suffix('.tmp')
    try:
        with tmp.open('w', encoding='utf-8') as fh:
            json.dump(store, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp), str(KEY_STORE_FILE))
        try:
            os.chmod(KEY_STORE_FILE, 0o600)
        except Exception:
            pass
    except Exception as e:
        logger.exception("Failed to write key store: %s", e)
        if tmp.exists():
            try: tmp.unlink()
            except Exception: pass
        raise

key_store = load_key_store()

# -----------------------
# Master key
# -----------------------
MASTER_KEY_ENV = os.environ.get('MASTER_KEY')
if MASTER_KEY_ENV:
    try:
        MASTER_KEY = bytes.fromhex(MASTER_KEY_ENV)
        if len(MASTER_KEY) != 32:
            raise ValueError("MASTER_KEY must be 32 bytes (64 hex chars).")
    except Exception as e:
        logger.error("Invalid MASTER_KEY: %s", e)
        raise
else:
    logger.warning("No MASTER_KEY set. Using temporary key (demo only).")
    MASTER_KEY = get_random_bytes(32)

# -----------------------
# Crypto helpers
# -----------------------
def encrypt_file_and_store_key(plaintext_path: Path, original_name: str):
    file_key = get_random_bytes(32)
    plaintext = plaintext_path.read_bytes()
    cipher = AES.new(file_key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    enc_path = plaintext_path.with_suffix(plaintext_path.suffix + '.enc')
    with enc_path.open('wb') as fh:
        fh.write(cipher.nonce + tag + ciphertext)

    try:
        plaintext_path.unlink()
    except Exception:
        logger.warning("Could not remove plaintext file %s", plaintext_path)

    # encrypt file_key with MASTER_KEY
    master_cipher = AES.new(MASTER_KEY, AES.MODE_GCM)
    encrypted_key, key_tag = master_cipher.encrypt_and_digest(file_key)
    key_store[enc_path.name] = {
        'nonce': master_cipher.nonce.hex(),
        'tag': key_tag.hex(),
        'key': encrypted_key.hex(),
        'original_name': original_name,
        'timestamp': int(time.time())
    }
    save_key_store(key_store)
    logger.info("Encrypted and stored key for %s", enc_path.name)
    return enc_path

def decrypt_file_key(filename: str):
    entry = key_store.get(filename)
    if not entry:
        return None
    try:
        nonce = bytes.fromhex(entry['nonce'])
        tag = bytes.fromhex(entry['tag'])
        encrypted_key = bytes.fromhex(entry['key'])
        cipher = AES.new(MASTER_KEY, AES.MODE_GCM, nonce=nonce)
        file_key = cipher.decrypt_and_verify(encrypted_key, tag)
        return file_key
    except Exception as e:
        logger.exception("Failed to decrypt file key for %s: %s", filename, e)
        return None

def decrypt_file_to_bytes(enc_path: Path, file_key: bytes):
    data = enc_path.read_bytes()
    nonce = data[:16]
    tag = data[16:32]
    ciphertext = data[32:]
    cipher = AES.new(file_key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

# -----------------------
# Routes
# -----------------------
@app.route('/', methods=['GET'])
def index():
    files = []
    for entry in sorted(UPLOAD_FOLDER.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if entry.is_file() and entry.name.endswith('.enc'):
            meta = key_store.get(entry.name, {})
            files.append({
                'enc_name': entry.name,
                'original_name': meta.get('original_name', entry.name),
                'timestamp': meta.get('timestamp')
            })
    return render_template('index.html', files=files)

@app.route('/upload', methods=['POST'])
def upload():
    if 'file' not in request.files:
        flash('No file part in request.', 'danger')
        return redirect(url_for('index'))

    uploaded = request.files['file']
    if uploaded.filename == '':
        flash('No selected file.', 'warning')
        return redirect(url_for('index'))

    original_name = secure_filename(uploaded.filename)
    if original_name == '':
        flash('Invalid filename after sanitization.', 'danger')
        return redirect(url_for('index'))

    name_root, ext = os.path.splitext(original_name)
    candidate = original_name
    counter = 0
    while True:
        plaintext_path = UPLOAD_FOLDER / candidate
        enc_candidate = plaintext_path.with_suffix(plaintext_path.suffix + '.enc')
        if not plaintext_path.exists() and not enc_candidate.exists():
            break
        counter += 1
        candidate = f"{name_root}_{int(time.time()) if counter==1 else counter}{ext}"

    plaintext_path = UPLOAD_FOLDER / candidate
    uploaded.save(str(plaintext_path))

    try:
        encrypt_file_and_store_key(plaintext_path, original_name)
        flash(f'File "{candidate}" uploaded and encrypted successfully.', 'success')
    except Exception:
        if plaintext_path.exists():
            plaintext_path.unlink()
        flash('Failed to encrypt file.', 'danger')
    return redirect(url_for('index'))

@app.route('/download/<filename>')
def download(filename):
    filename = secure_filename(filename)
    enc_path = UPLOAD_FOLDER / filename
    if not enc_path.exists():
        flash('Encrypted file not found.', 'warning')
        return redirect(url_for('index'))

    file_key = decrypt_file_key(filename)
    if file_key is None:
        flash('File key missing or corrupted. Cannot decrypt.', 'danger')
        return redirect(url_for('index'))

    try:
        plaintext = decrypt_file_to_bytes(enc_path, file_key)
        tmp = tempfile.NamedTemporaryFile(delete=False)
        tmp.write(plaintext)
        tmp.flush()
        tmp.close()
        original_name = key_store.get(filename, {}).get('original_name', filename.replace('.enc',''))
        response = send_file(tmp.name, as_attachment=True, download_name=original_name)
        @response.call_on_close
        def cleanup():
            try: os.remove(tmp.name)
            except Exception: pass
        return response
    except Exception:
        flash('Internal error decrypting file.', 'danger')
        return redirect(url_for('index'))

@app.route('/delete/<filename>', methods=['POST'])
def delete_file(filename):
    filename = secure_filename(filename)
    enc_path = UPLOAD_FOLDER / filename
    if not enc_path.exists():
        flash('File not found.', 'warning')
        return redirect(url_for('index'))

    try:
        enc_path.unlink()
        if filename in key_store:
            del key_store[filename]
            save_key_store(key_store)
        flash(f"File '{filename}' deleted successfully.", 'success')
    except Exception:
        flash('Failed to delete file.', 'danger')
    return redirect(url_for('index'))

# -----------------------
# Run app
# -----------------------
if __name__ == '__main__':
    app.run(debug=True)
