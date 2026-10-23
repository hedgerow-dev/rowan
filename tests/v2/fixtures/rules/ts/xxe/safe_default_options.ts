import express from "express";
import libxmljs from "libxmljs2";
import { parseStringPromise } from "xml2js";

const app = express();
app.use(express.text({ type: "application/xml" }));

app.post("/a", (req, res) => {
  res.json({ root: libxmljs.parseXml(req.body).root()?.name() });
});

app.post("/b", (req, res) => {
  res.json({ root: libxmljs.parseXml(req.body, { noent: false }).root()?.name() });
});

app.post("/c", async (req, res) => {
  res.json(await parseStringPromise(req.body));
});
