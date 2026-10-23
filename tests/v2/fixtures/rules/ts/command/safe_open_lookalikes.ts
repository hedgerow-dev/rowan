// Lookalikes: open() with a URL the app built itself, window.open in a browser
// (no local program runs), fs.open, and an OAuth URL that is only printed.
import open from "open";
import { promises as fs } from "fs";

export class LoggingProvider {
  constructor(private readonly port: number) {}

  async redirectToAuthorization(authorizationUrl: URL): Promise<void> {
    console.error(`Visit ${authorizationUrl.toString()} to authorize`);
    await open(`http://127.0.0.1:${this.port}/waiting`);
  }
}

export function popup(authorizationUrl: URL) {
  window.open(authorizationUrl.toString(), "_blank");
}

export async function readTarget(name: string) {
  return fs.open(name, "r");
}
