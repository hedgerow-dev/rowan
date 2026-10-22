import express from "express";

const app = express();

app.post("/calc", (req, res) => {
  const expr = req.body.expression;
  res.json({ result: eval(expr) }); // expect: http_input
});

app.get("/fn", (req, res) => {
  const fn = new Function("x", String(req.query.body)); // expect: http_input
  res.json({ result: fn(1) });
});

app.get("/plugin", (req, res) => {
  const plugin = require(`./plugins/${req.query.name}`); // expect: http_input
  res.json(plugin.describe());
});
