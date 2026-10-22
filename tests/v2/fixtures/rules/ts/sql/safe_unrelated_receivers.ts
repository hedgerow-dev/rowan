// Lookalike .query methods: Hono's request accessor, a GraphQL client, and
// a search index.
import { Hono } from "hono";
import express from "express";

const hono = new Hono();
const app = express();

hono.get("/search", (c) => {
  const q = c.req.query("q");
  return c.text(q ?? "");
});

app.get("/graphql", async (req, res) => {
  const data = await apollo.query({ query: USERS, variables: { name: req.query.name } });
  const hits = await index.query(String(req.query.q));
  res.json({ data, hits });
});
