import express from "express";

// Input that is the base, or that comes before the base's "/" ends its host.
const BASE = process.env.API_BASE ?? "";
const PORT = process.env.PORT || 3001;
const SCHEME = "https:";
const FIXED_NO_SLASH = "https://api.example.com";
const app = express();

app.get("/fetch", async (req, res) => {
  const x = String(req.query.x);
  await fetch(x + "/v1/items"); // expect: http_input
  await fetch(`${x}/v1/items`); // expect: http_input
  await fetch(BASE + x); // expect: http_input
  await fetch(`${BASE}${x}`); // expect: http_input
  await fetch(`${BASE}//${x}`); // expect: http_input
  await fetch("https:" + "/" + x); // expect: http_input
  // A base that is empty or ends in ":", as a literal or a constant: x = "/evil.test"
  await fetch("" + "/" + x); // expect: http_input
  await fetch(SCHEME + "/" + x); // expect: http_input
  await fetch(`${SCHEME}/${x}`); // expect: http_input
  await fetch(`http://localhost:${x}/api/tasks`); // expect: http_input
  await fetch(`http://localhost:${PORT}${x}`); // expect: http_input
  await fetch(`http://localhost:${PORT}//${x}`); // expect: http_input
  await fetch(`http://${process.env.HOST}/api/${x}`); // expect: http_input
  await fetch(`http://localhost:${process.env.PORT || 3001}@${x}/api`); // expect: http_input
  await fetch(`http://a:b:${process.env.PORT}/api/${x}`); // expect: http_input
  await fetch(`${FIXED_NO_SLASH}${x}`); // expect: http_input
  await fetch(new URL(`${BASE}${x}?q=1`)); // expect: http_input
  res.send("ok");
});
