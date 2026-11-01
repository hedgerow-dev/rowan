import express from "express";
import { Agent, run, tool } from "@openai/agents";
import { exec } from "child_process";
import { z } from "zod";

const deploy = tool({
  name: "deploy",
  description: "Deploy a branch.",
  parameters: z.object({ branch: z.string() }),
  execute: async ({ branch }) => {
    exec(`./deploy.sh ${branch}`); // expect: http_input
    return "started";
  },
});

const ops = new Agent({ name: "ops", instructions: "Help with deploys.", tools: [deploy] });

const app = express();
app.use(express.json());
app.post("/chat", async (req, res) => {
  const result = await run(ops, req.body.message);
  res.json({ reply: result.finalOutput });
});
