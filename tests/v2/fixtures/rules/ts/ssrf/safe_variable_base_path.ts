import express from "express";

// An operator-configured base URL with the input after it and a "/", "?" or "#":
// the base's host stands, whatever the input is.
const BASE = process.env.API_BASE ?? "";
const JINA_PREFIX = "https://r.jina.ai/";
const app = express();

app.get("/item", async (req, res) => {
  const x = String(req.query.id);
  await fetch(BASE + "/v1/items/" + x);
  await fetch(`${BASE}/v1/items/${x}?full=1`);
  await fetch(`${BASE}?q=${x}`);
  await fetch(`http://localhost:${process.env.PORT || 3001}/api/${x}`);
  await fetch(`${JINA_PREFIX}${x}`);
  const path = "/v2/code/diff";
  const params = new URLSearchParams({ q: x });
  await fetch(new URL(`${BASE}${path}?${params}`));
  res.send("ok");
});
