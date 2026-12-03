const { exec } = require('child_process');
const express = require('express');
const app = express();

function runSearch(userInput) {
  return eval(userInput);
}

function compileHandler(source) {
  return new Function(source);
}

function listFiles(req) {
  const commandFromRequest = String(req.query.command);
  const command = commandFromRequest;
  exec(command);
}

app.get('/preview', (req, res) => {
  const element = document.querySelector('#preview');
  const requestedMarkup = req.query.content;
  const markup = String(requestedMarkup);
  element.innerHTML = markup;
  const requestedDestination = req.query.next;
  const destination = String(requestedDestination);
  res.redirect(destination);
});

const clientOptions = { rejectUnauthorized: false };
