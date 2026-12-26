import express from "express";
import jwt from "jsonwebtoken";
import jsonwebtoken from "jsonwebtoken";
import * as jose from "jose";

const app = express();
const SECRET = "configured-secret";

app.get("/profile", (req, res) => {
  const token = String(req.headers.authorization ?? "");
  const payload = jwt.decode(token); // expect: http_input
  res.json(payload);
});

app.get("/account", (req, res) => {
  const token = String(req.query.token ?? "");
  const payload = jsonwebtoken.decode(token); // expect: http_input
  res.json(payload);
});

app.get("/claims", (req, res) => {
  const token = String(req.query.token ?? "");
  const claims = jose.decodeJwt(token); // expect: http_input
  res.json(claims);
});

app.get("/none", (req, res) => {
  const token = String(req.headers.authorization ?? "");
  const verified = jwt.verify(token, SECRET, { algorithms: ["HS256", "none"] }); // expect: http_input
  res.json(verified);
});
