import { execSync } from "child_process";

export function runShell(flags: string, ...hosts: string[]): string {
  return execSync(`ping ${flags} ${hosts.join(" ")}`).toString(); // expect: http_input
}
