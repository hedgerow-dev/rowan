import express from "express";

const app = express();
const DOCS = "https://docs.example.com/";

app.get("/a", (req, res) => {
  res.redirect("/orders/" + req.query.id);
});

app.get("/b", (req, res) => {
  res.redirect(`/search?q=${req.query.q}`);
});

app.get("/c", (req, res) => {
  res.redirect(301, DOCS + req.query.page);
});

app.get("/d", (req, res) => {
  res.redirect("/" + encodeURIComponent(String(req.query.slug)));
});

app.get("/e", (req, res) => {
  res.redirect(`https://app.example.com/teams/${req.params.team}`);
});

app.get("/f", (req, res) => {
  const callbackUrl = process.env.CALLBACK_URL ?? "";
  res.redirect(`${process.env.URL_APP}/invitation?token=${req.query.token}`);
  res.redirect(`${callbackUrl}?token=${req.query.token}`);
  res.redirect(`${callbackUrl}#${req.query.token}`);
  res.redirect(callbackUrl + "/login?next=" + req.query.next);
});
