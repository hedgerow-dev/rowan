// A function callback is the normal use of setTimeout; the tainted value is
// an argument to the function, not code.
import express from "express";

const app = express();

app.get("/later", (req, res) => {
  const name = String(req.query.name);
  setTimeout(() => res.send(`hello ${name}`), 100);
  setInterval(function () {
    console.log(name);
  }, 1000);
});
