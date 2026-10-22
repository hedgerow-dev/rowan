import Anthropic from "@anthropic-ai/sdk";
import got from "got";

const anthropic = new Anthropic();

export async function lookup(question: string): Promise<string> {
  const message = await anthropic.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 200,
    messages: [{ role: "user", content: `Which URL answers: ${question}? Reply with the URL only.` }],
  });
  const block = message.content[0];
  const url = block.type === "text" ? block.text : "";
  return got(url).text(); // expect: llm_output
}

export async function lookupPost(question: string): Promise<string> {
  const message = await anthropic.messages.create({ model: "claude-sonnet-4-5", max_tokens: 200, messages: [{ role: "user", content: question }] });
  const block = message.content[0];
  const r = await got.post(block.type === "text" ? block.text : "", { json: {} }); // expect: llm_output
  return r.body;
}
