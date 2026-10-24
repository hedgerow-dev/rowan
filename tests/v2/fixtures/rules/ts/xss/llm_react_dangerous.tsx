import { generateText } from "ai";
import { openai } from "@ai-sdk/openai";

export default async function Summary({ topic }: { topic: string }) {
  const { text } = await generateText({
    model: openai("gpt-4o-mini"),
    prompt: `Summarise ${topic} as HTML`,
  });
  return <div dangerouslySetInnerHTML={{ __html: text }} />; // expect: llm_output
}
