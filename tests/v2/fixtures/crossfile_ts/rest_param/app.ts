import express from "express";
import { runShell } from "./shell.js";

const app = express();

app.get("/ping", (req, res) => {
  res.send(runShell("-c 1", req.query.host));
});
