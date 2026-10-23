interface Model {
  name: string;
  path: string;
}

const models: Model[] = [];

export function normalize(s: string): string {
  return s.trim().toLowerCase();
}

export function getModel(name: string): Model {
  for (const m of models) {
    if (m.name === name) {
      return m;
    }
  }
  throw new Error("no such model");
}

export function modelPath(name: string): string {
  return "/models/" + name;
}
