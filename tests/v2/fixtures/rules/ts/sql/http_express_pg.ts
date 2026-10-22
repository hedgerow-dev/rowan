import express from "express";
import { Pool } from "pg";
import mysql from "mysql2/promise";

const app = express();
const pool = new Pool();
const connection = await mysql.createConnection({ host: "localhost" });

app.get("/users", async (req, res) => {
  const result = await pool.query(`SELECT * FROM users WHERE name = '${req.query.name}'`); // expect: http_input
  res.json(result.rows);
});

app.get("/orders", async (req, res) => {
  const sort = req.query.sort;
  const [rows] = await connection.execute("SELECT * FROM orders ORDER BY " + sort); // expect: http_input
  res.json(rows);
});

app.get("/config", async (req, res) => {
  const result = await pool.query({ text: "SELECT * FROM t WHERE k = '" + req.query.k + "'" }); // expect: http_input
  res.json(result.rows);
});
