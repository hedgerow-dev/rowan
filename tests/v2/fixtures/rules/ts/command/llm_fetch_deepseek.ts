import axios from "axios";
import { exec, execSync } from "child_process";

const DEEPSEEK = "https://api.deepseek.com";

export async function ask(task: string, base: string): Promise<string> {
  const res = await fetch(`${base}/chat/completions`, {
    method: "POST",
    body: JSON.stringify({ messages: [{ role: "user", content: task }] }),
  });
  const data = await res.json();
  return execSync(data.choices[0].message.content).toString(); // expect: llm_output
}

export async function askDeepseek(task: string): Promise<void> {
  const res = await fetch(DEEPSEEK + "/chat/completions", { method: "POST", body: task });
  const data = await res.json();
  exec(data.choices[0].message.reasoning_content); // expect: llm_output
}

export async function generate(prompt: string): Promise<void> {
  const r = await axios.post("http://localhost:11434/api/generate", { model: "llama3", prompt });
  exec(r.data.response); // expect: llm_output
}
