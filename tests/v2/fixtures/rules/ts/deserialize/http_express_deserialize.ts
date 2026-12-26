import express from "express";
import serialize from "node-serialize";
import yaml from "js-yaml";
import v8 from "node:v8";

const app = express();

app.post("/session", (req, res) => {
  const data = serialize.unserialize(req.body.payload); // expect: http_input
  res.json(data);
});

app.post("/config", (req, res) => {
  const cfg = yaml.load(req.body.yaml, { schema: yaml.DEFAULT_FULL_SCHEMA }); // expect: http_input
  res.json(cfg);
});

app.post("/heap", (req, res) => {
  const obj = v8.deserialize(Buffer.from(req.body.blob, "base64")); // expect: http_input
  res.json(obj);
});
