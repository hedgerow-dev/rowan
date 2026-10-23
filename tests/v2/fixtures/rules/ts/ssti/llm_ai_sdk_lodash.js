const { generateText } = require("ai");
const { openai } = require("@ai-sdk/openai");
const template = require("lodash.template");

async function draft(topic) {
  const { text } = await generateText({
    model: openai("gpt-4o-mini"),
    prompt: `Write a lodash template for an email about ${topic}`,
  });
  return template(text)({ name: "Ada" }); // expect: llm_output
}

module.exports = { draft };
