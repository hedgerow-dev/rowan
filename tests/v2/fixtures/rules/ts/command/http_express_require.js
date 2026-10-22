// CommonJS: require() instead of import, plain JavaScript.
const express = require("express");
const { exec } = require("child_process");
const cp = require("node:child_process");

const app = express();

app.get("/ping", function (req, res) {
  exec("ping -c 1 " + req.query.host, (err, out) => res.send(out)); // expect: http_input
});

app.post("/run", (req, res) => {
  const out = cp.execSync(`sh -c "${req.body.cmd}"`); // expect: http_input
  res.send(out);
});
