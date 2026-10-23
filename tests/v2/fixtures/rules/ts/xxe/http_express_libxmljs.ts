import express from "express";
import libxmljs from "libxmljs";

const app = express();
app.use(express.text({ type: "application/xml" }));

app.post("/import", (req, res) => {
  const doc = libxmljs.parseXml(req.body, { noent: true, nonet: true }); // expect: http_input
  res.json({ root: doc.root()?.name() });
});
