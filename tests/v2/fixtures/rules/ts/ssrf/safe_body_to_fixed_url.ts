// A tainted body or header sent to a fixed URL does not move the request.
import express from "express";
import axios from "axios";

const app = express();

app.post("/notify", async (req, res) => {
  await fetch("https://hooks.example.com/notify", {
    method: "POST",
    body: JSON.stringify({ text: req.body.text }),
    headers: { "x-user": String(req.headers["x-user"]) },
  });
  await axios.post("https://hooks.example.com/notify", req.body);
  res.sendStatus(202);
});
