import { execFileSync } from "child_process";

export function runShell(host: string): string {
  return execFileSync("ping", ["-c", "1", "--", host]).toString();
}
