import pickle
import sqlite3
import subprocess
from pathlib import Path
from flask import request

connection = sqlite3.connect(":memory:")
cursor = connection.cursor()

# Flask request input flowing into SQL text construction.
username = request.args.get("username")
cursor.execute(f"SELECT * FROM users WHERE username = '{username}'")

# Flask request input flowing into a shell command.
command = request.form.get("command")
subprocess.run(command, shell=True)

# FastAPI-style request input flowing into filesystem access.
filename = request.query_params.get("filename")
Path(filename).read_text()

# Django/Flask-style request body flowing into deserialization.
serialized = request.data
pickle.loads(serialized)
