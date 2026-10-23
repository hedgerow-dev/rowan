import express from "express";
import { openModel, readFile } from "./files.js";
import { getModel, modelPath, normalize } from "./store.js";

const app = express();

// normalize() hands the name back. getModel() looks a model up by that name and
// returns the stored record, so the path openModel() gets is the store's;
// modelPath() builds its path from the name, so readFile() gets the caller's.
app.get("/models", (req, res) => {
  const name = normalize(String(req.query.model));
  const model = getModel(name);
  openModel(model.path);
  readFile(modelPath(name));
  res.send("ok");
});
