import { Hono } from "hono";
import { sql } from "drizzle-orm";
import { AppDataSource, userRepository } from "./db.js";

const app = new Hono();

app.get("/drizzle", async (c) => {
  const name = c.req.query("name") ?? "";
  const query = sql`SELECT * FROM users WHERE name = ${name}`;
  return c.json(query);
});

app.get("/typeorm", async (c) => {
  const id = c.req.param("id");
  const rows = await AppDataSource.query("SELECT * FROM users WHERE id = $1", [id]);
  const more = await userRepository.query("SELECT * FROM users WHERE role = $1", [c.req.header("X-Role")]);
  return c.json({ rows, more });
});
