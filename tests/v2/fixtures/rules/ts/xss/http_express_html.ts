import express from "express";

const app = express();

app.get("/hello", (req, res) => {
  res.send(`<h1>Hello ${req.query.name}</h1>`); // expect: http_input
});

app.get("/search", (req, res) => {
  const q = req.query.q;
  res.status(404).send("<p>No results for " + q + "</p>"); // expect: http_input
});

app.get("/list", (req, res) => {
  let html = "<ul>";
  html += `<li>${req.query.item}</li>`;
  res.send(html); // expect: http_input
});

app.post("/preview", (req, res) => {
  res.type("html");
  res.send(req.body.draft); // expect: http_input
});

app.post("/raw", (req, res) => {
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.write(req.body.chunk); // expect: http_input
  res.end();
});
