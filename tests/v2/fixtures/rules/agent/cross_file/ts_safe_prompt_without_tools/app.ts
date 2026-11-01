import express from "express";
import { exec } from "child_process";
import { ChatOpenAI } from "@langchain/openai";

// A model with no tools whose reply is only shown. The exec below runs a fixed
// command and does not take the reply, and the Lambda-like client's invoke is
// not a model call.
const model = new ChatOpenAI({ model: "gpt-4o" });
const lambdaClient = { invoke: (payload: unknown) => payload };

const app = express();
app.get("/summary", async (req, res) => {
  const reply = await model.invoke(String(req.query.q));
  lambdaClient.invoke(req.query.q);
  exec("uptime");
  res.send(reply.content);
});
