// Input only in the path or query of a constant scheme and host.
import express from "express";
import axios from "axios";

const app = express();
const API = "https://api.example.com/v4/";

app.get("/user", async (req, res) => {
  const r = await fetch("https://api.example.com/users/" + req.query.id);
  res.json(await r.json());
});

app.get("/search", async (req, res) => {
  const r = await axios.get(`https://search.example.com/v1?q=${req.query.q}`);
  res.json(r.data);
});

app.get("/repo", async (req, res) => {
  const r = await fetch(API + req.params.owner + "/" + req.params.name);
  res.json(await r.json());
});

app.get("/taskmaster", async (req, res) => {
  const r = await fetch(`http://localhost:${process.env.PORT || 3001}/api/tasks/${encodeURIComponent(req.params.name)}`);
  const r2 = await fetch(`http://localhost:${process.env.PORT ?? 3001}/api/tasks/${encodeURIComponent(req.params.name)}`);
  const r3 = await fetch(`http://localhost:${process.env.PORT}/api/tasks/${encodeURIComponent(req.params.name)}`);
  const r4 = await fetch(`http://localhost:3001/api/tasks/${encodeURIComponent(req.params.name)}`);
  const r5 = await fetch(`http://[::1]:3001/api/tasks/${encodeURIComponent(req.params.name)}`);
  res.json([await r.json(), await r2.json(), await r3.json(), await r4.json(), await r5.json()]);
});
