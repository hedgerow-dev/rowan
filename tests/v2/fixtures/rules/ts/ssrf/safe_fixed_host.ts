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
