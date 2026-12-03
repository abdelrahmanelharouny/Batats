import random
import secrets
import requests
from flask import Flask, redirect, render_template
from lxml import etree
from Crypto.Cipher import AES

app = Flask(__name__)

def xss():
    return render_template("profile.html", name="visitor")

def ssrf():
    return requests.get("https://api.example.com/status", timeout=5)

def ssti():
    return render_template("welcome.html", name="visitor")

def xxe(xml_data):
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.fromstring(xml_data, parser=parser)

def open_redirect():
    return redirect("/dashboard")

def strong_cipher(key, nonce, data):
    return AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt(data)

def auth_from_environment(request, expected_key):
    return request.headers.get("X-API-Key") == expected_key

def scoped_lookup(request):
    return Document.objects.filter(owner=request.user).get(pk=request.GET.get("id"))

def server():
    app.run(debug=False)

def token():
    return secrets.token_urlsafe(32)


def non_security_random_value():
    sample_index = random.randint(0, 9)
    return sample_index
