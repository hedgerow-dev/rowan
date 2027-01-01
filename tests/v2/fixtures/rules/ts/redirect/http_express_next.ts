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

app.get("/base-slash", (req, res) => {
  const baseUrl = process.env.APP_URL ?? "";
  res.redirect(`${baseUrl}/${req.query.path}`); // expect: http_input
});

app.get("/tainted-base", (req, res) => {
  res.redirect(`${req.query.base}/login?ok=1`); // expect: http_input
});
