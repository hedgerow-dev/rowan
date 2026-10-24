import express from "express";
import { pickRunner } from "./shell.js";

const app = express();

app.get("/run", (req, res) => {
  const runner = pickRunner();
  res.send(runner.run(req.query.cmd));
});
