import { execSync, execFileSync } from "child_process";

export class DiskService {
  constructor(private readonly root: string) {}

  usage(dir: string): string {
    return this.run(`du -sh ${this.root}/${dir}`);
  }

  private run(command: string): string {
    return execSync(command).toString(); // expect: tool_param
  }
}

// Same method name, different class: only a typed receiver tells them apart.
export class SafeDiskService {
  constructor(private readonly root: string) {}

  usage(dir: string): string {
    return execFileSync("du", ["-sh", "--", `${this.root}/${dir}`]).toString();
  }
}
