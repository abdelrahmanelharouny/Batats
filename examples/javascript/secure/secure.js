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
  element.innerHTML = DOMPurify.sanitize(req.query.content ?? '');
  res.redirect('/home');
});

const clientOptions = { rejectUnauthorized: true };
