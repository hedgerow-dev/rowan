import express from "express";
import jwt from "jsonwebtoken";
import * as jose from "jose";

const app = express();
const SECRET = process.env.JWT_SECRET ?? "";
const KEY = new TextEncoder().encode(SECRET);

app.get("/profile", (req, res) => {
  const token = String(req.headers.authorization ?? "");
  const payload = jwt.verify(token, SECRET, { algorithms: ["HS256"] });
  res.json(payload);
});

app.get("/claims", async (req, res) => {
  const token = String(req.headers.authorization ?? "");
  const { payload } = await jose.jwtVerify(token, KEY);
  res.json(payload);
});
