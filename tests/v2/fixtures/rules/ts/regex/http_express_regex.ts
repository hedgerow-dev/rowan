import express from "express";

const app = express();

app.get("/search", (req, res) => {
  const pattern = String(req.query.pattern ?? "");
  const re = new RegExp(pattern); // expect: http_input
  res.json({ matched: re.test("sample input") });
});

app.get("/filter", (req, res) => {
  const re = RegExp(String(req.query.q ?? ""), "i"); // expect: http_input
  res.json({ matched: re.test("hello world") });
});
