from flask import Flask, jsonify, request
import os
import jwt
import sqlite3
import base64
import uuid
import time
def b64url_uint(val):
	b= val.to_bytes((val.bit_length() + 7) //8, "big")
	return base64.urlsafe_b64encode(b).rstrip(b"=").decode("utf-8")
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from datetime import datetime, timedelta
from argon2 import PasswordHasher
app = Flask(__name__)
ph = PasswordHasher()
request_times = []
DB_FILE = "totally_not_my_privateKeys.db"
fernet = Fernet(os.environ["NOT_MY_KEY"])
def generate_key():
	return rsa.generate_private_key(public_exponent=65537, key_size=2048)
def init_db():
	conn = sqlite3.connect(DB_FILE)
	cursor = conn.cursor()
	cursor.execute("""CREATE TABLE IF NOT EXISTS keys(kid INTEGER PRIMARY KEY AUTOINCREMENT, key BLOB, exp INTEGER)""")
	cursor.execute("""CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQIE, password_hash TEXT, email TEXT)""")
	cursor.execute("""CREATE TABLE IF NOT EXISTS auth_logs(id INTEGER PRIMARY KEY AUTOINCREMENT, request_ip TEXT, user_id INTEGER)""")
	conn.commit()
	conn.close()
def store_key(private_key, exp_time):
	pem = private_key.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.NoEncryption())
	encrypted_pem = fernet.encrypt(pem)
	conn = sqlite3.connect(DB_FILE)
	cursor = conn.cursor()
	cursor.execute("INSERT INTO keys (key, exp) VALUES (?, ?)", (encrypted_pem, int(exp_time.timestamp())))
	conn.commit()
	conn.close()
def setup_keys():
	init_db()
	conn = sqlite3.connect(DB_FILE)
	cursor = conn.cursor()
	cursor.execute("SELECT COUNT(*) FROM keys")
	count = cursor.fetchone()[0]
	conn.close()
	if count == 0:
		valid_key = generate_key()
		expired_key = generate_key()
		store_key(valid_key, datetime.utcnow() + timedelta(hours=1))
		store_key(expired_key, datetime.utcnow() - timedelta(hours=1))

#endpoint
@app.route("/.well-known/jwks.json", methods=["GET"])
def jwks():
	now = int(datetime.utcnow().timestamp())
	conn = sqlite3.connect(DB_FILE)
	cursor = conn.cursor()
	cursor.execute("SELECT kid, key FROM keys WHERE exp > ?", (now,))
	rows = cursor.fetchall()
	conn.close()
	
	jwk_keys = []
	for kid, key_data in rows:
		private_key = serialization.load_pem_private_key(fernet.decrypt(key_data), password=None)
		pub = private_key.public_key().public_numbers()
		jwk_keys.append({"kty": "RSA", "kid": str(kid), "use": "sig", "alg": "RS256", "n": b64url_uint(pub.n), "e": b64url_uint(pub.e)})
	return jsonify({"keys": jwk_keys})
@app.route("/register", methods=["POST"])
def register():
	data = request.get_json()
	username = data.get("username")
	email = data.get("email")
	if not username or not email:
		return jsonify({"error": "username and email required"}), 400
	password = str(uuid.uuid4())
	password_hash = ph.hash(password)
	conn = sqlite3.connect(DB_FILE)
	cursor = conn.cursor()
	try:
		cursor.execute("INSERT INTO users(username, password_hash, email) VALUES(?, ?, ?)",(username, password_hash, email))
		conn.commit()
	except sqlite3.IntegrityError:
		conn.close()
		returnjsonify({"error": "user already exists"}), 409
	conn.close()
	return jsonify({"password": password}), 201
@app.route("/auth", methods=["POST"])
def auth():
	global request_times
	current_time = time.time()
	request_times = [t for t in request_times if current_time - t < 1]
	if len(request_times) >= 10:
		return jsonify({"error": "Too many requests"}), 429
	request_times.append(current_time)
	now = int(datetime.utcnow().timestamp())
	use_expired = request.args.get("expired")
	conn = sqlite3.connect(DB_FILE)
	cursor = conn.cursor()
	if use_expired:
		cursor.execute("SELECT kid, key, exp FROM keys WHERE exp < ? LIMIT 1", (now, ))
	else:
		cursor.execute("SELECT kid, key, exp FROM keys WHERE exp > ? LIMIT 1", (now,))
	row = cursor.fetchone()
	conn.close()
	if row is None:
		return jsonify({"error": "No key found"}), 404
	kid, key_data, exp = row
	private_key = serialization.load_pem_private_key(fernet.decrypt(key_data), password=None)
	token = jwt.encode({"user": "fake_user", "exp": exp}, private_key, algorithm="RS256", headers = {"kid": str(kid)})
	return jsonify({"token": token})
if __name__ == "__main__":
	setup_keys()
	app.run(port=8080)

