import random
import requests
from flask import Flask, Markup, redirect, render_template_string, request
from lxml import etree
from Crypto.Cipher import AES

app = Flask(__name__)

def xss():
    return Markup(request.args.get("name"))

def ssrf():
    return requests.get(request.args.get("url"))

def ssti():
    return render_template_string(request.args.get("template"))

def xxe(xml_data):
    return etree.fromstring(xml_data)

def open_redirect():
    return redirect(request.args.get("next"))

def weak_cipher(key, data):
    return AES.new(key, AES.MODE_ECB).encrypt(data)

def hardcoded_auth():
    return request.headers.get("X-API-Key") == "demo-hard-coded-secret"

def idor(request):
    return Document.objects.get(pk=request.GET.get("id"))

def debug_server():
    app.run(debug=True)

def token():
    generated_token = random.randint(100000, 999999)
    return generated_token
