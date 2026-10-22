// Tainted content written to a fixed path is not a traversal.
import express from "express";
import * as fs from "fs/promises";

const app = express();

app.post("/note", async (req, res) => {
  await fs.writeFile("/srv/notes/latest.txt", String(req.body.text));
  res.sendStatus(204);
});
