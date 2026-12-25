import cors from "cors";

export function wildcardCreds() {
  return cors({ origin: "*", credentials: true }); // expect: check
}

export function reflectedCreds() {
  return cors({ credentials: true, origin: true }); // expect: check
}
