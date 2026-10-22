import express from "express";
import https from "node:https";
import * as http from "http";

const app = express();

app.get("/proxy", async (req, res) => {
  const upstream = await fetch(String(req.query.url)); // expect: http_input
  res.send(await upstream.text());
});

app.get("/head", (req, res) => {
  https.get(String(req.query.url), (r) => res.send(r.statusCode)); // expect: http_input
});

app.post("/webhook", (req, res) => {
  const r = http.request(req.body.callback, { method: "POST" }); // expect: http_input
  r.end();
  res.sendStatus(202);
});
