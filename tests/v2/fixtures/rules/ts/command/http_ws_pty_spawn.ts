import { WebSocketServer } from "ws";
import * as pty from "node-pty";
import { exec } from "child_process";

const wss = new WebSocketServer({ port: 8080 });

wss.on("connection", (ws) => {
  ws.on("message", (raw) => {
    const cmd = raw.toString();
    pty.spawn(cmd, []); // expect: http_input
  });

  ws.on("message", (raw: Buffer) => {
    const data = JSON.parse(raw.toString());
    pty.spawn("bash", ["-c", data.command]); // expect: http_input
  });

  ws.on("message", (raw) => {
    exec("run " + raw.toString()); // expect: http_input
  });
});

export function attachDirect(ws: WebSocket) {
  ws.on("message", (msg) => {
    pty.spawn("sh", ["-c", String(msg)]); // expect: http_input
  });
  ws.on("message", (msg) => {
    pty.spawn("bash", ["-l", "-c", String(msg)]); // expect: http_input
  });
  ws.on("message", (msg) => {
    pty.spawn("powershell.exe", ["-NoProfile", "-Command", String(msg)]); // expect: http_input
  });
  ws.on("message", (msg) => {
    pty.spawn("cmd.exe", ["/k", String(msg)]); // expect: http_input
  });
  ws.on("message", (msg) => {
    pty.spawn("/usr/local/bin/bash", ["-c", String(msg)]); // expect: http_input
  });
}
