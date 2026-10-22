import OpenAI from "openai";
import { Pool } from "pg";

const client = new OpenAI();
const pool = new Pool();

export async function ask(question: string) {
  const completion = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: `Write a SQL query for: ${question}` }],
  });
  const sqlText = completion.choices[0].message.content ?? "";
  const result = await pool.query(sqlText); // expect: llm_output
  return result.rows;
}
