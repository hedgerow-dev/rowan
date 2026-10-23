// The walk shapes with keys the code chose: a merge of two constant objects
// and a path setter called with a literal path.
import express from "express";

const app = express();
const DEFAULTS = { ui: { theme: "light" }, limits: { rows: 100 } };

function deepMerge(target: any, source: any) {
  for (const key in source) {
    if (typeof source[key] === "object") deepMerge(target[key] ?? (target[key] = {}), source[key]);
    else target[key] = source[key];
  }
}

function setPath(obj: any, path: string, value: unknown) {
  const keys = path.split(".");
  let cur = obj;
  for (const k of keys.slice(0, -1)) cur = cur[k] ?? (cur[k] = {});
  cur[keys[keys.length - 1]] = value;
}

app.get("/defaults", (req, res) => {
  const cfg = {};
  deepMerge(cfg, DEFAULTS);
  setPath(cfg, "limits.rows", Number(req.query.rows));
  res.json(cfg);
});
