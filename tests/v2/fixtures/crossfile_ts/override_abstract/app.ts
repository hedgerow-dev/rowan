import express from "express";
import { Tool } from "./base.js";
import { EchoTool, LoudShellTool } from "./tools.js";

const app = express();
const tool: Tool = new LoudShellTool();

app.get("/tool", (req, res) => {
  res.send(tool.invoke(req.query.arg));
});

app.get("/echo", (req, res) => {
  res.send(new EchoTool().twice(req.query.arg));
});
