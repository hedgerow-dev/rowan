import express from "express";
import * as fs from "fs";
import { createReadStream } from "node:fs";
import path from "path";

const app = express();
const ROOT = "/srv/files";

app.get("/download", (req, res) => {
  res.sendFile(path.join(ROOT, String(req.query.name))); // expect: http_input
});

app.get("/export", (req, res) => {
  res.download(`/srv/exports/${req.params.id}.csv`); // expect: http_input
});

app.get("/raw", (req, res) => {
  createReadStream(ROOT + "/" + req.query.name).pipe(res); // expect: http_input
});

app.delete("/files/:name", (req, res) => {
  fs.unlinkSync(path.resolve(ROOT, req.params.name)); // expect: http_input
  res.sendStatus(204);
});
