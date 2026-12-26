import express from "express";

const app = express();

app.get("/search", (req, res) => {
  const input = String(req.query.q ?? "");
  const re = new RegExp("^foo[0-9]+$");
  const re2 = RegExp("^[a-z]+$", "i");
  res.json({ a: re.test(input), b: re2.test(input) });
});
