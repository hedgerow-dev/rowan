import { execSync } from "child_process";
import { Tool } from "./base.js";

export class ShellTool extends Tool {
  exec(arg: string): string {
    return execSync(arg).toString(); // expect: http_input
  }
}

// Does not override exec: adds nothing.
export class LoudShellTool extends ShellTool {}

export class EchoTool extends Tool {
  exec(arg: string): string {
    return arg;
  }

  // this is an EchoTool here, so ShellTool's exec cannot run.
  twice(arg: string): string {
    return this.exec(arg) + this.exec(arg);
  }
}
