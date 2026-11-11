import { tool } from "@langchain/core/tools";
import * as fs from "fs";
import { z } from "zod";

export const readNote = tool(
  async ({ name }) => fs.readFileSync(`/srv/notes/${name}`, "utf8"), // expect: http_input
  {
    name: "read_note",
    description: "Read a note by name.",
    schema: z.object({ name: z.string() }),
  },
);
