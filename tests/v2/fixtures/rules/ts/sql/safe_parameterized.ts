// Bound parameters: the query text is constant.
import express from "express";
import { tool } from "ai";
import { Pool } from "pg";
import knex from "knex";
import { z } from "zod";

const app = express();
const pool = new Pool();
const db = knex({ client: "pg" });

app.get("/users", async (req, res) => {
  const result = await pool.query("SELECT * FROM users WHERE name = $1", [req.query.name]);
  res.json(result.rows);
});

export const lookupCustomer = tool({
  description: "Find a customer by name",
  inputSchema: z.object({ name: z.string() }),
  execute: async ({ name }) => {
    const rows = await db.raw("SELECT * FROM customers WHERE name = ?", [name]);
    return rows;
  },
});
