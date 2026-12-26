import express from "express";
import { execFile, spawn } from "child_process";

const app = express();

class AliasedRunner {
  _spawn: typeof spawn;
  _execFile: typeof execFile;

  constructor() {
    this._spawn = spawn;
    this._execFile = execFile;
  }

  runWithShellOpt(cmd: string) {
    let opts = { shell: true };
    return this._spawn("echo", [cmd], opts); // expect: http_input
  }

  runExecFileCb(cmd: string) {
    const opts = { shell: true };
    return this._execFile("echo", [cmd], opts, () => {}); // expect: http_input
  }

  runShellPath(cmd: string) {
    return this._spawn("echo", [cmd], { shell: "/bin/sh" }); // expect: http_input
  }

  runProgram(prog: string) {
    return this._spawn(prog, ["--version"]); // expect: http_input
  }
}

const runner = new AliasedRunner();

app.get("/shell-opt", (req, res) => {
  const child = runner.runWithShellOpt(String(req.query.cmd));
  child.stdout?.pipe(res);
});

app.get("/exec-file-cb", (req, res) => {
  runner.runExecFileCb(String(req.query.cmd));
  res.end("ok");
});

app.get("/shell-path", (req, res) => {
  const child = runner.runShellPath(String(req.query.cmd));
  child.stdout?.pipe(res);
});

app.get("/prog", (req, res) => {
  const child = runner.runProgram(String(req.query.prog));
  child.stdout?.pipe(res);
});
