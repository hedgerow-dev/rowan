import express from "express";

const app = express();

function mergeEach(target: any, source: any) {
  Object.keys(source).forEach((key) => {
    if (typeof source[key] === "object") mergeEach(target[key], source[key]);
    else target[key] = source[key]; // expect: http_input
  });
}

function mergeEntries(target: any, source: any) {
  for (const [key, value] of Object.entries(source)) {
    if (typeof value === "object") mergeEntries(target[key], value);
    else target[key] = value; // expect: http_input
  }
}

app.post("/a", (req, res) => {
  mergeEach({}, req.body);
  mergeEntries({}, req.body);
  res.sendStatus(204);
});
