import { tool } from "@langchain/core/tools";
import * as fs from "fs";
import * as path from "path";
import { z } from "zod";

export const readNote = tool(
  async ({ filename }) => fs.readFileSync(path.join("/data/notes", filename), "utf8"), // expect: tool_param
  { name: "read_note", description: "Read a note", schema: z.object({ filename: z.string() }) },
);

export const writeNote = tool(
  async ({ filename, text }: { filename: string; text: string }) => {
    const target = path.resolve("/data/notes", filename);
    fs.writeFileSync(target, text); // expect: tool_param
    return "saved";
  },
  { name: "write_note", description: "Write a note", schema: z.object({ filename: z.string(), text: z.string() }) },
);
