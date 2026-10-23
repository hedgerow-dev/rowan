// Recursion that builds new objects instead of writing into the ones it is
// given: a merge into a spread copy and a key-preserving transform. A
// "__proto__" key only sets the prototype of the fresh copy.
import express from "express";

const app = express();

function mergeCopy(left: Record<string, any>, right: Record<string, any>) {
  const merged: Record<string, any> = { ...left };
  for (const key in right) {
    if (typeof right[key] === "object") merged[key] = mergeCopy(merged[key] ?? {}, right[key]);
    else merged[key] = right[key];
  }
  return merged;
}

function stripNulls(obj: Record<string, any>): Record<string, any> {
  const out: Record<string, any> = {};
  for (const key in obj) {
    if (obj[key] !== null) out[key] = typeof obj[key] === "object" ? stripNulls(obj[key]) : obj[key];
  }
  return out;
}

app.post("/merge", (req, res) => {
  res.json(stripNulls(mergeCopy({ a: 1 }, req.body)));
});
