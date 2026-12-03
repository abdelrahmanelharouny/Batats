import shlex
import subprocess
from markupsafe import Markup
import httpx
from flask import request
from sqlalchemy import text
from starlette.responses import HTMLResponse, FileResponse, RedirectResponse
from jinja2 import Environment
from flask_cors import CORS

def sqlalchemy_raw_query(session):
    username = request.args.get("username")
    return session.execute(text(f"SELECT * FROM users WHERE username = '{username}'"))

def server_side_request():
    target = request.query_params.get("url")
    return httpx.Client().get(target)

def unsafe_download():
    filename = request.query_params.get("filename")
    return FileResponse(filename)

def unsafe_html_response():
    content = request.query_params.get("content")
    return HTMLResponse(content)

def unsafe_redirect():
    destination = request.query_params.get("next")
    return RedirectResponse(destination)

def unsafe_template_compile():
    source = request.args.get("template")
    return Environment().from_string(source).render()

def permissive_cors(app):
    CORS(app, origins="*")

def unsafe_shell_command():
    command = request.query_params.get("command")
    return subprocess.run("echo " + command, shell=True)

def unsafe_trusted_markup():
    return Markup(request.args.get("content"))
