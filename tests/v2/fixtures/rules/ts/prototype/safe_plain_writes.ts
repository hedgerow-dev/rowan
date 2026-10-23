// Input-chosen keys on one level only: a counter, a lookup table, a copy and
// Object.assign. None walks into a nested object, so none reaches
// Object.prototype.
import express from "express";

const app = express();
const counts: Record<string, number> = {};
const labels: Record<string, string> = {};

function tally(words: string[]) {
  for (const w of words) {
    counts[w] = (counts[w] || 0) + 1;
  }
}

function shallowCopy(source: Record<string, unknown>) {
  const out: Record<string, unknown> = {};
  for (const key in source) {
    out[key] = source[key];
  }
  return out;
}

app.post("/count", (req, res) => {
  tally(req.body.words);
  labels[req.query.id as string] = req.body.label;
  res.json({ copy: shallowCopy(req.body), merged: Object.assign({}, req.body) });
});
