import express from "express";
import yaml from "js-yaml";

const app = express();

app.post("/session", (req, res) => {
  const data = JSON.parse(String(req.body.payload));
  res.json(data);
});

app.post("/config-safe-load", (req, res) => {
  const cfg = yaml.safeLoad(req.body.yaml);
  res.json(cfg);
});

app.post("/config-safe-schema", (req, res) => {
  const cfg = yaml.load(req.body.yaml, { schema: yaml.DEFAULT_SAFE_SCHEMA });
  res.json(cfg);
});
