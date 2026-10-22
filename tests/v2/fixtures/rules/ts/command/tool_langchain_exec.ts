import { tool, DynamicStructuredTool, DynamicTool } from "@langchain/core/tools";
import { exec } from "node:child_process";
import { promisify } from "node:util";
import { z } from "zod";

const run = promisify(exec);

export const diskUsage = tool(
  async ({ dir }) => {
    const { stdout } = await run(`du -sh ${dir}`); // expect: tool_param
    return stdout;
  },
  { name: "disk_usage", description: "Disk usage of a directory", schema: z.object({ dir: z.string() }) },
);

export const ping = new DynamicStructuredTool({
  name: "ping",
  description: "Ping a host",
  schema: z.object({ host: z.string() }),
  func: async ({ host }) => {
    const { stdout } = await run("ping -c 1 " + host); // expect: tool_param
    return stdout;
  },
});

export const shell = new DynamicTool({
  name: "shell",
  description: "Run a command",
  func: async (command: string) => {
    const { stdout } = await run(command); // expect: tool_param
    return stdout;
  },
});
