import OpenAI from "openai";
import { writeFile } from "node:fs/promises";

const client = new OpenAI();

export async function saveReport(topic: string): Promise<void> {
  const completion = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: `Suggest a file name for a report on ${topic}` }],
  });
  const name = completion.choices[0].message.content ?? "report.md";
  await writeFile(`/srv/reports/${name}`, "pending"); // expect: llm_output
}
