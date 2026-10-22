import { execSync } from "child_process";

// An expression-bodied arrow: its body is its return value.
export const runIt = (cmd: string): string => execSync(cmd).toString(); // expect: http_input
