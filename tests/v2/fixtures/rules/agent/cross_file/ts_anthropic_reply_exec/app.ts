import express from "express";
import Anthropic from "@anthropic-ai/sdk";
import { execSync } from "child_process";

const anthropic = new Anthropic();
const app = express();
app.use(express.json());

app.post("/fix", async (req, res) => {
  const message = await anthropic.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 512,
    messages: [{ role: "user", content: `Give one shell command to ${req.body.task}` }],
  });
  const block = message.content[0];
  const command = block.type === "text" ? block.text : "true";
  res.send(execSync(command).toString()); // expect: http_input
});
