const Koa = require("koa");
const Router = require("@koa/router");
const { MongoClient } = require("mongodb");

const app = new Koa();
const router = new Router();
const db = new MongoClient(process.env.MONGO_URL).db("app");

router.get("/users", async (ctx) => {
  ctx.body = await db.collection("users").findOne({ name: ctx.query.name }); // expect: http_input
});

router.post("/report", async (ctx) => {
  const pipeline = [{ $match: ctx.request.body.match }, { $count: "n" }];
  ctx.body = await db.collection("orders").aggregate(pipeline).toArray(); // expect: http_input
});

app.use(router.routes());
