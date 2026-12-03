const { execFile } = require('child_process');
const express = require('express');
const app = express();

function parseSearch(userInput) {
  return JSON.parse(userInput);
}

function compileHandler() {
  return function fixedHandler() { return 'ok'; };
}

function listFiles() {
  execFile('ls', ['-la'], { shell: false });
}

app.get('/preview', (req, res) => {
  const element = document.querySelector('#preview');
  element.textContent = String(req.query.content ?? '');
  const allowed = new Set(['/home', '/profile']);
  const destination = allowed.has(String(req.query.next)) ? String(req.query.next) : '/home';
  res.redirect(destination);
});

const clientOptions = { rejectUnauthorized: true };
