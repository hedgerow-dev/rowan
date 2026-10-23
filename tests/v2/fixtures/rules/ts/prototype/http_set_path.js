const express = require("express");

const app = express();
const config = {};

function setPath(obj, path, value) {
  const keys = path.split(".");
  let cur = obj;
  for (let i = 0; i < keys.length - 1; i++) {
    const k = keys[i];
    if (!cur[k]) cur[k] = {};
    cur = cur[k];
  }
  cur[keys[keys.length - 1]] = value; // expect: http_input
}

function setSlashPath(obj, path, value) {
  const parts = path.split("/");
  let cur = obj;
  while (parts.length > 1) {
    const p = parts.shift();
    cur = cur[p] = cur[p] || {};
  }
  cur[parts[0]] = value; // expect: http_input
}

app.get("/config/set", (req, res) => {
  setPath(config, req.query.key, req.query.value);
  res.json(config);
});

app.post("/config/tree", (req, res) => {
  setSlashPath(config, req.body.path, req.body.value);
  res.json(config);
});
