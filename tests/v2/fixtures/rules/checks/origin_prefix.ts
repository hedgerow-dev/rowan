// Origin and Referer checked by prefix or substring (ts-origin-prefix-check).
import type { IncomingMessage } from "node:http";

const ALLOWED = ["http://localhost", "http://127.0.0.1"];

export function validOrigin(req: IncomingMessage): boolean {
  const origin = req.headers.origin;
  if (!origin) return true;
  return ALLOWED.some((a) => origin.startsWith(a)); // expect: check
}

export function fromLocalhost(origin: string): boolean {
  return origin.includes("localhost"); // expect: check
}

export function refererOk(referer: string): boolean {
  return referer.indexOf("http://127.0.0.1") === 0; // expect: check
}
