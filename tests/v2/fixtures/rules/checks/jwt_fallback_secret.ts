import jwt from "jsonwebtoken";
import * as j from "jsonwebtoken";

const JWT_SECRET = process.env.JWT_SECRET || "dev-fallback-secret"; // expect: check
var SIGNING_SECRET = process.env.VAR_SECRET || "var-fallback"; // expect: check

export function issue(payload: object) {
  return jwt.sign(payload, JWT_SECRET); // expect: check
}

export function issueNamespace(payload: object) {
  return j.sign(payload, SIGNING_SECRET); // expect: check
}

export function issueInline(payload: object) {
  return jwt.sign(payload, process.env.SECRET ?? "fallback"); // expect: check
}

export function verifyLiteral(token: string) {
  return jwt.verify(token, "hardcoded-secret"); // expect: check
}
