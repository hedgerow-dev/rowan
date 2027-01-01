import express from "express";
import { chromium } from "playwright";

const app = express();

app.get("/shot", async (req, res) => {
  const url = String(req.query.url);
  const browser = await chromium.launch();
  const page = await browser.newPage();
  await page.goto(url); // expect: http_input
  res.send(await page.title());
});
