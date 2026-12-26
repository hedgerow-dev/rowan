import express from "express";
import { spawn } from "child_process";

const app = express();

class SafeAliasedRunner {
  _spawn: typeof spawn;

  constructor() {
    this._spawn = spawn;
  }

  runFixed(arg: string) {
    return this._spawn("echo", [arg], { shell: false });
  }

  runDisabled(arg: string) {
    const opts = { shell: true };
    opts.shell = false;
    return this._spawn("echo", [arg], opts);
  }
}

app.get("/safe", (req, res) => {
  const runner = new SafeAliasedRunner();
  const child = runner.runFixed(String(req.query.msg));
  child.stdout?.pipe(res);
  runner.runDisabled(String(req.query.msg));
});
