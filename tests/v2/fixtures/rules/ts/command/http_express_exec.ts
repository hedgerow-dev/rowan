import express, { Request, Response } from "express";
import { exec, execSync } from "child_process";

const app = express();

app.get("/ping", (req, res) => {
  const host = req.query.host;
  exec(`ping -c 1 ${host}`, (err, out) => res.send(out)); // expect: http_input
});

app.post("/convert", async (req: Request, res: Response) => {
  const name = req.body.name;
  res.send(execSync("convert " + name + " out.png")); // expect: http_input
});

export function status(request: Request, response: Response) {
  const out = execSync("systemctl status " + request.params.unit); // expect: http_input
  response.send(out);
}
