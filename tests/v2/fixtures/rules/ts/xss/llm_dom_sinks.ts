import OpenAI from "openai";

const client = new OpenAI({ dangerouslyAllowBrowser: true });

export async function showAnswer(el: HTMLElement, question: string) {
  const completion = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: question }],
  });
  const answer = completion.choices[0].message.content ?? "";
  el.innerHTML = answer; // expect: llm_output
  el.insertAdjacentHTML("beforeend", `<p>${answer}</p>`); // expect: llm_output
  document.write(answer); // expect: llm_output
}
