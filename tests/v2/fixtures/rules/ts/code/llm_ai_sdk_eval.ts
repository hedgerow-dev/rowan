import { generateText } from "ai";
import { openai } from "@ai-sdk/openai";
import OpenAI from "openai";

const client = new OpenAI();

export async function calculate(question: string): Promise<unknown> {
  const { text } = await generateText({
    model: openai("gpt-4o-mini"),
    prompt: `Write one JavaScript expression that answers: ${question}`,
  });
  return eval(text); // expect: llm_output
}

export async function chart(question: string): Promise<unknown> {
  const response = await client.responses.create({ model: "gpt-4o-mini", input: question });
  const fn = new Function("data", response.output_text); // expect: llm_output
  return fn([]);
}
