export interface Runner {
  run(cmd: string): string;
}

export interface NamedRunner extends Runner {
  name: string;
}

export abstract class Fetcher {
  abstract fetch(url: string): string;

  get(url: string): string {
    return this.fetch(url);
  }
}

export class Store {
  save(x: string): string {
    return x;
  }
}

export class Lone {
  go(): string {
    return "";
  }
}
