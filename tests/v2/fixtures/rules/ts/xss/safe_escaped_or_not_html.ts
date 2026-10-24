import express from "express";
import DOMPurify from "dompurify";
import escapeHtml from "escape-html";
import OpenAI from "openai";

const app = express();
const client = new OpenAI();

app.get("/api/echo", (req, res) => {
  res.json({ q: req.query.q });
});

app.get("/api/send", (req, res) => {
  res.send({ q: req.query.q });
});

app.get("/text", (req, res) => {
  res.type("text/plain");
  res.send(`<b>${req.query.q}</b>`);
});

app.get("/hello", (req, res) => {
  res.send(`<h1>Hello ${escapeHtml(String(req.query.name))}</h1>`);
});

app.get("/link", (req, res) => {
  res.render("link", { q: req.query.q });
});

export async function showAnswer(el: HTMLElement, question: string) {
  const completion = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: question }],
  });
  const answer = completion.choices[0].message.content ?? "";
  el.textContent = answer;
  el.innerHTML = DOMPurify.sanitize(answer);
}
