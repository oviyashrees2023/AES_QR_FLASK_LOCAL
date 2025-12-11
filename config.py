import os
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# app secret
SECRET_KEY = os.environ.get("FLASK_SECRET", "dev-secret-change-me")

# folders
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
UPLOAD_FOLDER = os.path.join(INSTANCE_DIR, "uploads")
ENC_FOLDER = os.path.join(INSTANCE_DIR, "enc_files")
QR_FOLDER = os.path.join(BASE_DIR, "static", "qrs")

# DB
DB_PATH = os.path.join(INSTANCE_DIR, "securelocal.db")

# defaults
DEFAULT_EXPIRY_HOURS = 24

# ensure directories exist
for d in (INSTANCE_DIR, UPLOAD_FOLDER, ENC_FOLDER, QR_FOLDER):
    os.makedirs(d, exist_ok=True)
