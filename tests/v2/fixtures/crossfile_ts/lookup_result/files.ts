import fs from "fs";

export function openModel(path: string): Buffer {
  return fs.readFileSync(path);
}

export function readFile(path: string): Buffer {
  return fs.readFileSync(path); // expect: http_input
}
