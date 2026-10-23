import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "prefs", version: "1.0.0" });

class Store {
  private state: Record<string, any> = {};

  merge(target: Record<string, any>, patch: Record<string, any>) {
    for (const key in patch) {
      if (typeof patch[key] === "object" && patch[key] !== null) {
        this.merge(target[key] ?? (target[key] = {}), patch[key]);
      } else {
        target[key] = patch[key]; // expect: tool_param
      }
    }
  }

  static assignDeep(target: any, patch: any) {
    for (const key in patch) {
      if (typeof patch[key] === "object") Store.assignDeep(target[key], patch[key]);
      else target[key] = patch[key]; // expect: tool_param
    }
  }

  apply(patch: Record<string, any>) {
    this.merge(this.state, patch);
  }
}

const store = new Store();

server.tool("set_prefs", { prefs: z.record(z.any()) }, async ({ prefs }) => {
  store.apply(prefs);
  Store.assignDeep({}, prefs);
  return { content: [{ type: "text", text: "ok" }] };
});
