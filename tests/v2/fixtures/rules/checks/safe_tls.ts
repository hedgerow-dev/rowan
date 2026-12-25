import https from "node:https";

export function safeAgent(): https.Agent {
  return new https.Agent({ rejectUnauthorized: true });
}

export function defaultAgent(): https.Agent {
  return new https.Agent({ keepAlive: true });
}

export function enableGlobally(): void {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1";
}
