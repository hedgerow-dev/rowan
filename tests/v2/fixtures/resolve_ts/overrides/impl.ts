import { Fetcher, NamedRunner, Runner, Store } from "./base";

export class ShellRunner implements Runner {
  run(cmd: string): string {
    return cmd;
  }
}

export class Labelled implements NamedRunner {
  name = "x";
  run = (cmd: string): string => cmd;
}

export class ShellFetcher extends Fetcher {
  fetch(url: string): string {
    return url;
  }

  again(url: string): string {
    return this.fetch(url);
  }
}

export class LoggedShell extends ShellFetcher {
  fetch(url: string): string {
    return super.fetch(url);
  }
}

export class CachedStore extends Store {
  flush(x: string): string {
    return this.save(x);
  }
}

export class SafeStore extends Store {
  save(x: string): string {
    return x.trim();
  }
}
