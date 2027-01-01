// Origin checks that compare the whole value or the parsed host (ts-origin-prefix-check).
const ALLOWED = new Set(["http://localhost:3000", "http://127.0.0.1:3000"]);

export function validOrigin(origin: string | undefined): boolean {
  return origin === undefined || ALLOWED.has(origin);
}

export function validHost(origin: string): boolean {
  return ["localhost", "127.0.0.1"].includes(new URL(origin).hostname);
}

export function isWebOrigin(origin: string): boolean {
  return origin.startsWith("https://") || origin.startsWith("http://");
}

export function onLocalPage(): boolean {
  return window.location.origin.startsWith("http://localhost");
}

export function callbackHost(): string {
  const origin = window.location.origin;
  return origin.includes("://localhost") ? origin.replace("://localhost", "://127.0.0.1") : origin;
}

export function formatChecks(origin: string, corsConfig: { origin: string | string[] }, reqOrigin: string): boolean {
  let localOrigin = window.location.origin;
  const { origin: pageOrigin } = window.location;
  const corsOk = Array.isArray(corsConfig.origin) && corsConfig.origin.includes(reqOrigin);
  return (
    corsOk ||
    origin.includes("://") ||
    origin.includes("\r\n") ||
    origin.indexOf("://", 0) > 0 ||
    origin.indexOf(":") > 0 ||
    origin.includes("http://") ||
    origin.startsWith("/") ||
    origin.startsWith("ws://") ||
    origin.startsWith("https:") ||
    localOrigin.startsWith("http://localhost") ||
    pageOrigin.startsWith("http://localhost")
  );
}

export function allowlistAndLiterals(optsOrigin: string[], origin: string, field: string): boolean {
  return optsOrigin.includes(origin) || !["rpId", "rpName", "origin"].includes(field);
}
