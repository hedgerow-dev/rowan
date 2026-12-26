import jwt from "jsonwebtoken";
import type { JwtPayload } from "jsonwebtoken";

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  throw new Error("JWT_SECRET is required");
}

function verify(x: string, mode: string) {
  return `${x}:${mode}`;
}

export function localHelper(x: string): JwtPayload | string {
  return verify(x, "strict");
}

export function issue(payload: object) {
  return jwt.sign(payload, JWT_SECRET);
}

export function verifyEmpty(token: string) {
  const empty = "";
  return jwt.verify(token, empty);
}

export function verifyWhitespace(token: string) {
  return jwt.verify(token, "   ");
}
