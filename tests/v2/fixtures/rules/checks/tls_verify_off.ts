import https from "node:https";

export function insecureAgent(): https.Agent {
  return new https.Agent({ rejectUnauthorized: false }); // expect: check
}

export function disableGlobally(): void {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // expect: check
}

export function disableBracket(): void {
  process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"; // expect: check
}
