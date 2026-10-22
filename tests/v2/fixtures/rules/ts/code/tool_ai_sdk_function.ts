import { tool } from "ai";
import { z } from "zod";

export const formula = tool({
  description: "Evaluate a spreadsheet formula",
  inputSchema: z.object({ formula: z.string() }),
  execute: async ({ formula }) => {
    const fn = Function("row", "return " + formula); // expect: tool_param
    return fn({ a: 1 });
  },
});

export const later = tool({
  description: "Schedule a snippet",
  inputSchema: z.object({ snippet: z.string(), delay: z.number() }),
  execute: async (input) => {
    setTimeout(input.snippet, input.delay); // expect: tool_param
    return "scheduled";
  },
});
