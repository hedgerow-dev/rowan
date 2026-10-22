// A number pasted into SQL carries no quotes.
import express from "express";
import { Pool } from "pg";

const app = express();
const pool = new Pool();

app.get("/page", async (req, res) => {
  const limit = parseInt(String(req.query.limit), 10);
  const offset = Number(req.query.offset);
  const result = await pool.query(`SELECT * FROM items LIMIT ${limit} OFFSET ${offset}`);
  res.json(result.rows);
});
