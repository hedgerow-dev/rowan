import { tool } from "ai";
import { execFileSync, spawnSync } from "node:child_process";
import { z } from "zod";

export const runScript = tool({
  description: "Run a maintenance script",
  inputSchema: z.object({ script: z.string() }),
  execute: async ({ script }) => {
    const out = spawnSync("/bin/sh", ["-c", script]); // expect: tool_param
    return out.stdout.toString();
  },
});

export const grep = tool({
  description: "Search the logs",
  inputSchema: z.object({ pattern: z.string() }),
  execute: async (input) => {
    return execFileSync("grep", ["-r", input.pattern, "/var/log"], { shell: true }); // expect: tool_param
  },
});
