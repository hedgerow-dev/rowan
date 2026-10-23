import express from "express";

const app = express();
app.use(express.json());
const settings: Record<string, any> = {};

function isObject(v: unknown): v is Record<string, any> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function deepMerge(target: Record<string, any>, source: Record<string, any>) {
  for (const key in source) {
    if (isObject(source[key])) {
      if (!isObject(target[key])) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key]; // expect: http_input
    }
  }
  return target;
}

const mergeInto = (target: any, source: any) => {
  for (const key of Object.keys(source)) {
    if (isObject(source[key])) {
      target[key] = target[key] ?? {};
      mergeInto(target[key], source[key]);
    } else {
      target[key] = source[key]; // expect: http_input
    }
  }
};

app.post("/settings", (req, res) => {
  deepMerge(settings, req.body);
  res.json(settings);
});

app.patch("/prefs", (req, res) => {
  mergeInto({}, JSON.parse(req.body.prefs));
  res.sendStatus(204);
});
