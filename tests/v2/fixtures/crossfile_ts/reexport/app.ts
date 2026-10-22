import express from "express";
import { readWorkspace } from "./lib";

const app = express();

app.get("/file", (req, res) => {
  res.send(readWorkspace(req.query.name));
});
