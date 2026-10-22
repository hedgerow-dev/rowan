// A number cannot carry shell metacharacters.
import express from "express";
import { execSync } from "child_process";

const app = express();

app.get("/tail", (req, res) => {
  const lines = parseInt(String(req.query.lines), 10);
  res.send(execSync(`tail -n ${lines} /var/log/app.log`));
});

app.get("/kill", (req, res) => {
  const pid = Number(req.query.pid);
  res.send(execSync("kill -0 " + pid));
});
