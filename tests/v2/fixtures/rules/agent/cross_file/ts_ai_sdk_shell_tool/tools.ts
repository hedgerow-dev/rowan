import { tool } from "ai";
import { execSync } from "child_process";
import { z } from "zod";

function runShell(command: string): string {
  return execSync(command).toString(); // expect: http_input
}

export const tools = {
  shell: tool({
    description: "Run a shell command on the build host.",
    inputSchema: z.object({ command: z.string() }),
    async execute({ command }) {
      return runShell(command);
    },
  }),
};
