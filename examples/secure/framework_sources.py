import sqlite3
import subprocess
import yaml
from pathlib import Path
from flask import request

connection = sqlite3.connect(":memory:")
cursor = connection.cursor()

# Parameterized SQL does not interpolate untrusted values into the query.
username = request.args.get("username")
cursor.execute("SELECT * FROM users WHERE username = ?", (username,))

# No shell is invoked and the argument is a fixed validated value.
subprocess.run(["ping", "127.0.0.1"], shell=False, check=True)

# Filesystem access uses a fixed application-owned path.
Path("config/application.toml").read_text()

# Explicit safe loader must not be reported as unsafe deserialization.
payload = request.data
yaml.load(payload, Loader=yaml.SafeLoader)
