const { exec } = require('child_process');
const express = require('express');
const app = express();

function runSearch(userInput) {
  return eval(userInput);
}

function compileHandler(source) {
  return new Function(source);
}

function listFiles(command) {
  exec(command);
}

app.get('/preview', (req, res) => {
  const element = document.querySelector('#preview');
  element.innerHTML = req.query.content;
  res.redirect(req.query.next);
});

const clientOptions = { rejectUnauthorized: false };
