import express from "express";
// A path alias with no tsconfig to say where it points: the compiler cannot
// resolve it, so the call is matched to the one repo function by that name.
import { runIt } from "@app/impl";

const app = express();

app.get("/run", (req, res) => {
  res.send(runIt(req.query.cmd));
});
