import { exec } from "child_process";

// A front end calling its own back end: that back end's answer, not a model's.
export async function postToOwnChatRoute(text: string): Promise<void> {
  const res = await fetch("/assistant/api/chat", { method: "POST", body: text });
  const data = await res.json();
  exec(data.reply);
}

export async function embedWithOllama(text: string): Promise<void> {
  const res = await fetch("http://localhost:11434/api/embeddings", { method: "POST", body: text });
  const data = await res.json();
  exec("store " + data.embedding[0]);
}
