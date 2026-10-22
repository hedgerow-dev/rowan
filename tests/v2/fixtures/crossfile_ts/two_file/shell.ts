import { execSync } from "child_process";

export function runShell(cmd: string): string {
  return execSync(`ping -c 1 ${cmd}`).toString(); // expect: http_input
}
