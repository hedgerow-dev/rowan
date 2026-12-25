import cors from "cors";

export function allowlistCreds() {
  return cors({ origin: "https://app.example.com", credentials: true });
}

export function wildcardNoCreds() {
  return cors({ origin: "*" });
}

export function wildcardFalseCreds() {
  return cors({ origin: "*", credentials: false });
}
