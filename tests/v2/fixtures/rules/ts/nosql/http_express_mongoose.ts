import express from "express";
import { Order } from "./models/order";
import User from "./models/user";

const app = express();
app.use(express.json());

app.post("/login", async (req, res) => {
  const user = await User.findOne({ email: req.body.email, password: req.body.password }); // expect: http_input
  res.json({ ok: Boolean(user) });
});

app.get("/orders", async (req, res) => {
  const orders = await Order.find(req.query); // expect: http_input
  res.json(orders);
});

app.post("/orders/cancel", async (req, res) => {
  await Order.updateMany({ owner: req.body.owner }, { $set: { cancelled: true } }); // expect: http_input
  res.sendStatus(204);
});

app.get("/orders/mine", async (req, res) => {
  const rows = await Order.$where(`this.owner == '${req.query.owner}'`); // expect: http_input
  res.json(rows);
});

app.post("/exists", async (req, res) => {
  res.send(String(await User.findOne({ email: req.body.email }))); // expect: http_input
});
