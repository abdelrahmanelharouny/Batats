import html
import shlex
import subprocess
import markupsafe
import httpx
from flask import request
from sqlalchemy import text
from starlette.responses import HTMLResponse, FileResponse, RedirectResponse
from jinja2 import Environment
from werkzeug.utils import secure_filename
from flask_cors import CORS

def parameterized_sql(session):
    username = request.args.get("username")
    return session.execute(text("SELECT * FROM users WHERE username = :username"), {"username": username})

def fixed_destination_request():
    return httpx.Client().get("https://api.example.com/health", timeout=5)

def safe_download():
    filename = secure_filename(request.query_params.get("filename"))
    return FileResponse("/srv/app/uploads/" + filename)

def escaped_html_response():
    content = html.escape(request.query_params.get("content"))
    return HTMLResponse(content)

def fixed_redirect():
    return RedirectResponse("/dashboard")

def static_template():
    return Environment().from_string("Welcome {{ name }}").render(name="visitor")

def restrictive_cors(app):
    CORS(app, origins=["https://app.example.com"])

def shell_quoted_command():
    command = request.query_params.get("command")
    return subprocess.run("echo " + shlex.quote(command), shell=True)

def escaped_trusted_markup():
    return markupsafe.Markup(markupsafe.escape(request.args.get("content")))
