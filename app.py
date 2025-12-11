import os, io, base64, secrets, datetime
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, jsonify
from flask_login import LoginManager, login_user, logout_user, login_required, current_user, UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

import config
from utils import db_utils, crypto_utils, qr_utils

# init DB
db_utils.init_db()

app = Flask(__name__)
app.config['SECRET_KEY'] = config.SECRET_KEY
app.config['UPLOAD_FOLDER'] = config.UPLOAD_FOLDER
app.config['ENC_FOLDER'] = config.ENC_FOLDER
app.config['QR_FOLDER'] = config.QR_FOLDER

login_manager = LoginManager(app)
login_manager.login_view = "login"

# Lightweight User wrapper for flask-login when pulling from DB
class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]
        self.password_hash = row["password_hash"]
        self.public_key = row["public_key"]
        self.private_key_enc = row["private_key_enc"]

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

@login_manager.user_loader
def load_user(user_id):
    row = db_utils.get_user_by_id(int(user_id))
    if not row: return None
    return User(row)

# ----- routes -----
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username").strip()
        password = request.form.get("password")
        if not username or not password:
            flash("Username and password required", "danger"); return redirect(url_for("register"))
        if db_utils.get_user_by_username(username):
            flash("Username exists", "warning"); return redirect(url_for("register"))
        hash_pw = generate_password_hash(password)
        pub_pem, priv_enc = crypto_utils.generate_rsa_keypair(password)
        uid = db_utils.create_user(username, hash_pw, pub_pem, priv_enc)
        db_utils.add_log(uid, "register", f"user {username} registered")
        flash("Registered — please login", "success")
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        username = request.form.get("username")
        password = request.form.get("password")
        row = db_utils.get_user_by_username(username)
        if not row or not check_password_hash(row["password_hash"], password):
            flash("Invalid credentials", "danger"); return redirect(url_for("login"))
        user = User(row)
        login_user(user)
        db_utils.add_log(user.id, "login", f"user {user.username} logged in")
        return redirect(url_for("dashboard"))
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    db_utils.add_log(current_user.id, "logout", f"user {current_user.username} logged out")
    logout_user()
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def dashboard():
    # show other users as possible recipients
    conn = db_utils.get_conn()
    rows = conn.execute("SELECT id, username FROM users WHERE id != ?", (current_user.id,)).fetchall()
    conn.close()
    return render_template("dashboard.html", users=rows)

@app.route("/encrypt", methods=["GET","POST"])
@login_required
def encrypt():
    if request.method=="POST":
        recipient_id = int(request.form.get("recipient_id"))
        recipient = db_utils.get_user_by_id(recipient_id)
        if not recipient:
            flash("Recipient not found", "danger"); return redirect(url_for("encrypt"))

        # optional expiry hours
        expiry_hours = int(request.form.get("expiry_hours") or config.DEFAULT_EXPIRY_HOURS)
        expires_at = (datetime.datetime.utcnow() + datetime.timedelta(hours=expiry_hours)).isoformat()

        text_data = request.form.get("text_data", "").strip()
        file = request.files.get("file")

        if not text_data and (not file or file.filename==""):
            flash("Provide text or file to encrypt", "warning"); return redirect(url_for("encrypt"))

        # prepare payload bytes and filename
        if text_data:
            payload = text_data.encode()
            src_filename = "text_" + secrets.token_hex(6) + ".txt"
        else:
            fname = file.filename
            safe_name = secrets.token_hex(6) + "_" + fname
            upload_path = os.path.join(app.config['UPLOAD_FOLDER'], safe_name)
            file.save(upload_path)
            with open(upload_path,"rb") as f: payload = f.read()
            src_filename = safe_name

        # encrypt payload (AES-GCM)
        data_key = crypto_utils.generate_data_key()
        enc_bytes = crypto_utils.encrypt_bytes_with_data_key(data_key, payload)
        enc_filename = src_filename + ".enc"
        enc_path = os.path.join(app.config['ENC_FOLDER'], enc_filename)
        with open(enc_path, "wb") as f: f.write(enc_bytes)

        # wrap data key with recipient public key
        enc_data_key = crypto_utils.encrypt_data_key_for_recipient(data_key, recipient["public_key"])
        enc_data_key_b64 = base64.urlsafe_b64encode(enc_data_key).decode()

        # store share record
        sid = db_utils.insert_share(current_user.id, recipient_id, src_filename, enc_path, enc_data_key_b64, expires_at)

        # Build token: recipient_id|enc_filename|base64(enc_data_key)
        token = f"{recipient_id}|{enc_filename}|{enc_data_key_b64}"

        # generate QR
        qr_filename = qr_utils.generate_qr(token, app.config['QR_FOLDER'])

        db_utils.add_log(current_user.id, "share_created", f"share_id={sid} to recipient={recipient['username']} enc={enc_filename}")

        return render_template("encrypt_done.html", qr_path=qr_filename, token=token, presigned=None)

    conn = db_utils.get_conn()
    rows = conn.execute("SELECT id, username FROM users WHERE id != ?", (current_user.id,)).fetchall()
    conn.close()
    return render_template("encrypt.html", users=rows)

@app.route("/decrypt", methods=["GET","POST"])
@login_required
def decrypt():
    if request.method=="POST":
        priv_pw = request.form.get("priv_password")
        token_text = request.form.get("token_text","").strip()
        qr_img = request.files.get("qr_image")

        if qr_img and qr_img.filename:
            temp = os.path.join(app.config['UPLOAD_FOLDER'], secrets.token_hex(8) + ".png")
            qr_img.save(temp)
            token_text = qr_utils.decode_qr_from_image(temp)

        if not token_text:
            flash("Please provide token or QR image", "warning"); return redirect(url_for("decrypt"))

        try:
            rid_str, enc_fname, enc_data_key_b64 = token_text.split("|",2)
            rid = int(rid_str)
        except Exception as e:
            flash("Malformed token", "danger"); return redirect(url_for("decrypt"))

        # check recipient match and expiry
        if rid != current_user.id:
            flash("This token is not addressed to you", "danger"); return redirect(url_for("decrypt"))

        # find share record
        # Note: enc_fname is stored as basename in shares.enc_path
        # We search by enc_path basename
        conn = db_utils.get_conn()
        r = conn.execute("SELECT * FROM shares WHERE enc_path LIKE ?", (f"%{enc_fname}",)).fetchone()
        conn.close()
        if not r:
            flash("Share record not found", "danger"); return redirect(url_for("decrypt"))

        # expiry check
        if r["expires_at"]:
            expires = datetime.datetime.fromisoformat(r["expires_at"])
            if datetime.datetime.utcnow() > expires:
                flash("Share expired", "danger"); return redirect(url_for("decrypt"))

        enc_data_key = base64.urlsafe_b64decode(enc_data_key_b64.encode())
        # decrypt wrapped AES key using recipient private key (encrypted PEM stored)
        priv_pem_enc = db_utils.get_user_by_id(current_user.id)["private_key_enc"]
        try:
            data_key = crypto_utils.decrypt_data_key_with_private(enc_data_key, priv_pem_enc, priv_pw)
        except Exception as e:
            flash("Failed to decrypt data key: check your private-key password", "danger"); return redirect(url_for("decrypt"))

        # load encrypted file bytes
        enc_path = r["enc_path"]
        if not os.path.exists(enc_path):
            flash("Encrypted payload not found on server", "danger"); return redirect(url_for("decrypt"))
        with open(enc_path,"rb") as f: enc_payload = f.read()
        try:
            raw = crypto_utils.decrypt_bytes_with_data_key(data_key, enc_payload)
        except Exception as e:
            flash("Payload decryption failed", "danger"); return redirect(url_for("decrypt"))

        db_utils.add_log(current_user.id, "decrypt", f"share_id={r['id']} owner={r['owner_id']}")

        if r["filename"].startswith("text_"):
            text = raw.decode(errors="replace")
            meta = {
                "Share ID": r["id"],
                "Sender ID": r["owner_id"],
                "Decrypted At": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                "Expires At": r["expires_at"]
            }
            return render_template("decrypt_result.html",
                                   decrypted_text=text,
                                   file_url=None,
                                   filename=None,
                                   meta=meta)
        else:
            filename = "decrypted_" + r["filename"]
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            with open(file_path, "wb") as f:
                f.write(raw)
            meta = {
                "Share ID": r["id"],
                "Sender ID": r["owner_id"],
                "Decrypted At": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                "Expires At": r["expires_at"]
            }
            return render_template("decrypt_result.html",
                                   decrypted_text=None,
                                   file_url=url_for('static', filename='uploads/'+filename),
                                   filename=filename,
                                   meta=meta)

    return render_template("decrypt.html")

# QR decode endpoint for webcam: receives base64 image via POST JSON {image: "data:image/png;base64,...."}
@app.route("/decode_frame", methods=["POST"])
def decode_frame():
    data = request.json.get("image")
    if not data:
        return jsonify({"ok": False, "error": "no image"}), 400
    # strip header
    if data.startswith("data:"):
        b64 = data.split(",",1)[1]
    else:
        b64 = data
    import base64, tempfile
    blob = base64.b64decode(b64)
    tmp = tempfile.NamedTemporaryFile(suffix=".png", delete=False)
    tmp.write(blob); tmp.flush(); tmp.close()
    try:
        token = qr_utils.decode_qr_from_image(tmp.name)
        return jsonify({"ok": True, "token": token})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 200
    finally:
        try: os.unlink(tmp.name)
        except: pass

@app.route("/logs")
@login_required
def logs():
    rows = db_utils.list_logs(current_user.id)
    return render_template("logs.html", logs=rows)

if __name__ == "__main__":
    app.run(debug=True)
