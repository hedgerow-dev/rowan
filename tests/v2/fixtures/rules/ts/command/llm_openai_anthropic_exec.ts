import OpenAI from "openai";
import Anthropic from "@anthropic-ai/sdk";
import { generateText } from "ai";
import { openai } from "@ai-sdk/openai";
import { execSync } from "child_process";

const client = new OpenAI();
const anthropic = new Anthropic();

export async function suggestAndRun(task: string): Promise<string> {
  const completion = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: `Give one shell command to ${task}` }],
  });
  const command = completion.choices[0].message.content ?? "";
  return execSync(command).toString(); // expect: llm_output
}

export async function claudeRun(task: string): Promise<string> {
  const message = await anthropic.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 256,
    messages: [{ role: "user", content: task }],
  });
  const block = message.content[0];
  return execSync(block.type === "text" ? block.text : "true").toString(); // expect: llm_output
}

export async function aiSdkRun(task: string): Promise<string> {
  const { text } = await generateText({ model: openai("gpt-4o-mini"), prompt: task });
  return execSync(`sh -c '${text}'`).toString(); // expect: llm_output
}
