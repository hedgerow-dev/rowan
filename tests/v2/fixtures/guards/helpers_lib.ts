// Helpers imported by helpers.ts.

const LIB_NAME_RE = /^[a-z]{1,20}$/;

export function libValidName(name: string): boolean {
  if (LIB_NAME_RE.test(name)) {
    return true;
  }
  return false;
}

export function libUnchecked(name: string): boolean {
  LIB_NAME_RE.test(name);
  return true;
}
