import session from "express-session";

export function setInsecureCookie(res: any, token: string): void {
  res.cookie("sid", token, { httpOnly: false, secure: true }); // expect: check
  res.cookie("auth", token, { httpOnly: true, secure: false }); // expect: check
}

export function insecureSession() {
  return session({ secret: "s", cookie: { httpOnly: false, secure: true } }); // expect: check
}
