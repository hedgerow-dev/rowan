import express from "express";

// Input that is the base, or that comes before the base's "/" ends its host.
const BASE = process.env.API_BASE ?? "";
const app = express();

app.get("/fetch", async (req, res) => {
  const x = String(req.query.x);
  await fetch(x + "/v1/items"); // expect: http_input
  await fetch(`${x}/v1/items`); // expect: http_input
  await fetch(BASE + x); // expect: http_input
  await fetch(`${BASE}${x}`); // expect: http_input
  await fetch(`${BASE}//${x}`); // expect: http_input
  await fetch("https:" + "/" + x); // expect: http_input
  res.send("ok");
});
