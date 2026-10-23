import express from "express";

const app = express();

app.get("/login/done", (req, res) => {
  res.redirect(String(req.query.next)); // expect: http_input
});

app.get("/moved", (req, res) => {
  res.redirect(301, req.query.to as string); // expect: http_input
});

app.post("/back", (req, res) => {
  res.location(req.body.returnTo); // expect: http_input
  res.sendStatus(302);
});

app.get("/rel", (req, res) => {
  res.redirect("/" + req.query.path); // expect: http_input
});
