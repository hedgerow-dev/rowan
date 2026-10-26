export function plain(x: string): string {
  return x;
}

export default function dflt(x: string): string {
  return x;
}

export const arrow = (x: string) => x;

export class Box {
  constructor(readonly v: string) {}

  get(k: string): string {
    return k;
  }

  static make(): Box {
    return new Box("");
  }

  ping(): void {}
}

export class Other {
  ping(): void {}
}

export class NoCtor {}

export const obj = {
  name: "obj",

  run(x: string): string {
    return x;
  },
};

export function overloaded(x: string): string;
export function overloaded(x: number): number;
export function overloaded(x: any) {
  return x;
}
