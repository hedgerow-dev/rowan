import { Hono } from "hono";
import { sql } from "drizzle-orm";
import { AppDataSource, userRepository } from "./db.js";

const app = new Hono();

app.get("/drizzle", async (c) => {
  const name = c.req.query("name") ?? "";
  const query = sql.raw(`SELECT * FROM users WHERE name = '${name}'`); // expect: http_input
  return c.json(query);
});

app.get("/typeorm-ds", async (c) => {
  const id = c.req.param("id");
  const rows = await AppDataSource.query("SELECT * FROM users WHERE id = " + id); // expect: http_input
  return c.json(rows);
});

app.get("/typeorm-repo", async (c) => {
  const role = c.req.header("X-Role") ?? "";
  const rows = await userRepository.query(`SELECT * FROM users WHERE role = '${role}'`); // expect: http_input
  return c.json(rows);
});
