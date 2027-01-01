import express from "express";
import { chromium } from "playwright";

const app = express();

app.get("/fixed", async (req, res) => {
  const uid = String(req.query.uid);
  const browser = await chromium.launch();
  const page = await browser.newPage();
  await page.goto(`https://example.com/users/${uid}`);
  res.send(await page.title());
});
