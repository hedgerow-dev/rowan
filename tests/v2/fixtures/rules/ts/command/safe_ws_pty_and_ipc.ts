import { WebSocketServer } from "ws";
import * as pty from "node-pty";
import { exec, execFile } from "child_process";

// Ordinary Node IPC and generic EventEmitter message listeners are not WebSocket sources.
process.on("message", (msg) => {
  exec(String(msg));
});
emitter.on("message", (msg) => {
  exec(String(msg));
});
childProcess.on("message", (msg) => {
  exec(String(msg));
});

const wss = new WebSocketServer({ port: 8080 });

wss.on("connection", (ws) => {
  ws.on("message", (raw) => {
    // Fixed executable with non-command-string flag is not a shell command sink.
    pty.spawn("bash", ["--login", raw.toString()]);
    execFile("ls", [raw.toString()]);
  });
});
