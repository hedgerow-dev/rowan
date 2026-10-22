import Router from "@koa/router";
import axios from "axios";

const router = new Router();
const api = axios.create({ timeout: 5000 });

router.get("/fetch", async (ctx) => {
  const r = await axios.get(String(ctx.query.url)); // expect: http_input
  ctx.body = r.data;
});

router.post("/relay", async (ctx) => {
  const r = await api.post(ctx.request.body.target, ctx.request.body.payload); // expect: http_input
  ctx.body = r.status;
});

router.get("/config", async (ctx) => {
  const r = await axios({ url: ctx.query.url as string, method: "GET" }); // expect: http_input
  ctx.body = r.data;
});
