import express from "express";
import { ObjectId } from "mongodb";
import { PrismaClient } from "@prisma/client";
import { Product } from "./models/product";
import User from "./models/user";

const app = express();
const prisma = new PrismaClient();
const tags = ["a", "b"];

app.post("/login", async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email), password: String(req.body.password) });
  res.json({ ok: Boolean(user) });
});

app.get("/users/:id", async (req, res) => {
  res.json(await User.findOne({ _id: req.params.id }));
});

app.get("/users/by-oid", async (req, res) => {
  res.json(await User.findOne({ _id: new ObjectId(String(req.query.id)) }));
});

app.get("/products", async (req, res) => {
  res.json(await Product.findOne({ where: { slug: req.query.slug } }));
});

app.get("/accounts", async (req, res) => {
  res.json(await prisma.account.deleteMany({ where: { owner: req.body.owner } }));
});

app.get("/tags", (req, res) => {
  res.json(tags.find((t) => t === req.query.tag));
});

app.get("/articles", async (req, res) => {
  const limit = Number.parseInt(req.query.size as string);
  const latest = new Date(req.query.latest as string);
  const q = typeof req.query.q === "string" ? req.query.q : undefined;
  const tag = req.query.tag.trim().toLowerCase();
  res.json(await User.find({ limit, latest, q, tag }));
});
