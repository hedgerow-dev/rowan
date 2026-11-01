import express from "express";
import { generateText } from "ai";
import { openai } from "@ai-sdk/openai";
import { tools } from "./tools";

const app = express();
app.use(express.json());

app.post("/ask", async (req, res) => {
  const { text } = await generateText({
    model: openai("gpt-4o"),
    system: "You are the build assistant.",
    prompt: req.body.question,
    tools,
  });
  res.json({ text });
});
