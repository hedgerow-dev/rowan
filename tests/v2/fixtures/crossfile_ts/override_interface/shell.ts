import { execSync } from "child_process";
import { Runner } from "./types.js";

class ShellRunner implements Runner {
  run(cmd: string): string {
    return execSync(cmd).toString(); // expect: http_input
  }
}

export function pickRunner(): Runner {
  return new ShellRunner();
}
