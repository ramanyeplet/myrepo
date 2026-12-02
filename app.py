
import sqlite3
import uuid
from datetime import datetime
from io import BytesIO

import boto3
from botocore.client import Config
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, send_file
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = "cloudbox-secret-key"

BUCKET = "cloudbox-files"
DB_NAME = "cloudbox.db"

# Koneksi Object Storage MinIO
s3 = boto3.client(
    "s3",
    endpoint_url="http://localhost:9000",
    aws_access_key_id="minioadmin",
    aws_secret_access_key="minioadmin",
    region_name="us-east-1",
    config=Config(signature_version="s3v4")
)


# Membuat database
def init_db():
    conn = sqlite3.connect(DB_NAME)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            filename TEXT,
            object_key TEXT,
            size INTEGER,
            upload_date TEXT
        )
    """)

    conn.commit()
    conn.close()


# Cek login
def login_required():
    return "username" in session


# Halaman utama
@app.route("/")
def index():
    if login_required():
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# Register
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = generate_password_hash(
    request.form["password"],
    method="pbkdf2:sha256"
)

        conn = sqlite3.connect(DB_NAME)

        try:
            conn.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, password)
            )
            conn.commit()
            flash("Registrasi berhasil!")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Username sudah digunakan!")

        finally:
            conn.close()

    return render_template("register.html")


# Login
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect(DB_NAME)

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        conn.close()

        if user and check_password_hash(user[2], password):
            session["username"] = username
            return redirect(url_for("dashboard"))

        flash("Username atau password salah!")

    return render_template("login.html")


# Dashboard
@app.route("/dashboard")
def dashboard():
    if not login_required():
        return redirect(url_for("login"))

    conn = sqlite3.connect(DB_NAME)

    files = conn.execute(
        "SELECT * FROM files WHERE username = ? ORDER BY id DESC",
        (session["username"],)
    ).fetchall()

    conn.close()

    return render_template("dashboard.html", files=files)


# Upload file ke Object Storage
@app.route("/upload", methods=["POST"])
def upload():
    if not login_required():
        return redirect(url_for("login"))

    file = request.files.get("file")

    if not file or not file.filename:
        flash("Pilih file terlebih dahulu!")
        return redirect(url_for("dashboard"))

    filename = secure_filename(file.filename)
    object_key = f"{session['username']}/{uuid.uuid4().hex}_{filename}"

    data = file.read()

    # Mengirim file ke MinIO
    s3.put_object(
        Bucket=BUCKET,
        Key=object_key,
        Body=data,
        ContentType=file.mimetype or "application/octet-stream"
    )

    # Menyimpan informasi file ke SQLite
    conn = sqlite3.connect(DB_NAME)

    conn.execute("""
        INSERT INTO files
        (username, filename, object_key, size, upload_date)
        VALUES (?, ?, ?, ?, ?)
    """, (
        session["username"],
        filename,
        object_key,
        len(data),
        datetime.now().strftime("%d-%m-%Y %H:%M")
    ))

    conn.commit()
    conn.close()

    flash("File berhasil diupload ke Object Storage!")
    return redirect(url_for("dashboard"))


# Download file dari Object Storage
@app.route("/download/<int:file_id>")
def download(file_id):
    if not login_required():
        return redirect(url_for("login"))

    conn = sqlite3.connect(DB_NAME)

    item = conn.execute(
        "SELECT filename, object_key FROM files WHERE id = ? AND username = ?",
        (file_id, session["username"])
    ).fetchone()

    conn.close()

    if not item:
        return "File tidak ditemukan", 404

    response = s3.get_object(
        Bucket=BUCKET,
        Key=item[1]
    )

    return send_file(
        BytesIO(response["Body"].read()),
        as_attachment=True,
        download_name=item[0]
    )


# Hapus file
@app.route("/delete/<int:file_id>", methods=["POST"])
def delete(file_id):
    if not login_required():
        return redirect(url_for("login"))

    conn = sqlite3.connect(DB_NAME)

    item = conn.execute(
        "SELECT object_key FROM files WHERE id = ? AND username = ?",
        (file_id, session["username"])
    ).fetchone()

    if item:
        s3.delete_object(
            Bucket=BUCKET,
            Key=item[0]
        )

        conn.execute(
            "DELETE FROM files WHERE id = ? AND username = ?",
            (file_id, session["username"])
        )

        conn.commit()

    conn.close()

    return redirect(url_for("dashboard"))


# Logout
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# Menjalankan aplikasi
if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5001, debug=False)