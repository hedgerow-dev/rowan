import fs from "fs";

export function readWorkspace(name: string): Buffer {
  return fs.readFileSync(name); // expect: http_input
}
