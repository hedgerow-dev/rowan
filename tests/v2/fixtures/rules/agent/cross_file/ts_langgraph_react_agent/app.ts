import express from "express";
import { ChatOpenAI } from "@langchain/openai";
import { createReactAgent } from "@langchain/langgraph/prebuilt";
import { readNote } from "./notes";

const agent = createReactAgent({
  llm: new ChatOpenAI({ model: "gpt-4o" }),
  tools: [readNote],
});

const app = express();
app.get("/notes", async (req, res) => {
  const result = await agent.invoke({
    messages: [{ role: "user", content: String(req.query.q) }],
  });
  res.json(result.messages.at(-1));
});
