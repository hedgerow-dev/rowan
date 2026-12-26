import crypto from "crypto";
import express from "express";
import { execFile, execFileSync, spawn } from "child_process";

const app = express();

app.get("/git-terminator", (req, res) => {
  const ref = String(req.query.ref);
  res.send(execFileSync("git", ["log", "--oneline", "--", ref]).toString());
});

app.get("/guard-throw", (req, res) => {
  const ref = String(req.query.ref);
  if (ref.startsWith("-")) {
    throw new Error("invalid ref");
  }
  res.send(execFileSync("git", ["show", ref]).toString());
});

app.get("/guard-branch", (req, res) => {
  const pod = String(req.query.pod);
  if (!pod.startsWith("-")) {
    res.send(execFileSync("kubectl", ["get", pod]).toString());
    return;
  }
  res.status(400).end("bad");
});

app.get("/non-dash-prefix", (req, res) => {
  const ref = String(req.query.ref);
  const pod = String(req.query.pod);
  execFileSync("git", ["show", "refs/heads/" + ref]);
  execFileSync("kubectl", ["get", `pods/${pod}`]);
  res.end("ok");
});

app.get("/hash-digest", (req, res) => {
  const digest = crypto.createHash("sha256").update(String(req.query.id)).digest("hex");
  execFileSync("git", ["log", digest]);
  res.end("ok");
});

app.get("/non-curated", (req, res) => {
  const host = String(req.query.host);
  const user = String(req.query.user);
  spawn("ping", ["-c", "1", host]);
  execFileSync("id", [user]);
  res.end("ok");
});

app.get("/options-only", (req, res) => {
  const dir = String(req.query.dir);
  execFile("git", { cwd: dir });
  const opts = { cwd: dir };
  execFile("git", opts);
  res.end("ok");
});

class SafeCliRunner {
  _spawn: typeof spawn;
  constructor() {
    this._spawn = spawn;
  }
  runSsh(host: string) {
    return this._spawn("ssh", ["-o", "StrictHostKeyChecking=accept-new", "--", host, "uptime"]);
  }
  runSshVarTerminator(host: string) {
    const args = ["-o", "StrictHostKeyChecking=accept-new", "--", host, "uptime"];
    return this._spawn("ssh", args);
  }
  runSshVarNoDash(host: string) {
    if (host.startsWith("-")) throw new Error("bad host");
    const args = ["-o", "StrictHostKeyChecking=accept-new", host, "uptime"];
    return this._spawn("ssh", args);
  }
  runNonCuratedVar(host: string) {
    const args = ["-c", "1", host];
    return this._spawn("ping", args);
  }
  runOptionsVar(dir: string) {
    const opts: any = { cwd: dir };
    return this._spawn("ssh", opts);
  }
}

app.get("/aliased-ssh-safe", (req, res) => {
  const r = new SafeCliRunner();
  const child = r.runSsh(String(req.query.host));
  child.stdout?.pipe(res);
  r.runSshVarTerminator(String(req.query.host));
  r.runSshVarNoDash(String(req.query.host));
  r.runNonCuratedVar(String(req.query.host));
  r.runOptionsVar(String(req.query.dir));
});
