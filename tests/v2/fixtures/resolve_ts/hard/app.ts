import dflt, { plain, arrow, Box, NoCtor, Other, obj, overloaded } from "./lib/helpers.js";
import * as h from "./lib/helpers.js";
import { renamed } from "./lib";
import { missing } from "./nowhere.js";
import { unique } from "@alias/unique";

export function main(a: any, either: Box | Other, cb: (s: string) => void): void {
  plain(a);
  dflt(a);
  arrow(a);
  h.plain(a);
  renamed(a);
  const box = new Box(a);
  box.get(a);
  Box.make();
  new NoCtor();
  obj.run(a);
  overloaded(a);
  either.ping();
  cb(a);
  a.anything(a);
  a.get(a);
  missing(a);
  unique(a);
  a[0](a);
}

const handlers = {
  run(x: string): void {
    plain(x);
  },
};

class App {
  run(): void {
    this.helper("x");
    handlers.run("y");
  }

  private helper(x: string): string {
    return plain(x);
  }
}

export const handle = async (x: string): Promise<void> => {
  const app = new App();
  app.run();
  plain(x);
};

export default function () {
  plain("top");
}

const pending = [1].map((n) => plain(String(n)));
