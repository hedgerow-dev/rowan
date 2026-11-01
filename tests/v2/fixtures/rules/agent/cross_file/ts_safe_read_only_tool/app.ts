import express from "express";
import { streamText, tool } from "ai";
import { openai } from "@ai-sdk/openai";
import { z } from "zod";

// The model reads attacker text, but its one tool only formats a string.
const toolkit = {
  shout: tool({
    description: "Upper-case some text.",
    inputSchema: z.object({ text: z.string() }),
    execute: async ({ text }) => text.toUpperCase(),
  }),
};

const app = express();
app.get("/ask", async (req, res) => {
  const result = streamText({
    model: openai("gpt-4o"),
    messages: [{ role: "user", content: String(req.query.q) }],
    tools: toolkit,
  });
  result.pipeTextStreamToResponse(res);
});
