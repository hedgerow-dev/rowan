import session from "express-session";

export function setSecureCookie(res: any, token: string): void {
  res.cookie("sid", token, { httpOnly: true, secure: true, sameSite: "lax" });
}

export function secureSession() {
  return session({ secret: "s", cookie: { httpOnly: true, secure: true } });
}
