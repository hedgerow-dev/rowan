import express from "express";
import { MongoClient } from "mongodb";

const app = express();
app.use(express.json());
const users = new MongoClient(process.env.MONGO_URL ?? "").db("app").collection("users");

app.post("/reset", async (req, res) => {
  const user = await users.findOne({ resetToken: req.body.token }); // expect: http_input
  res.json({ ok: Boolean(user) });
});
