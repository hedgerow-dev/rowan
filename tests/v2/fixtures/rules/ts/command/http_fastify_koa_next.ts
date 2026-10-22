import Fastify, { FastifyRequest } from "fastify";
import Router from "@koa/router";
import type { NextApiRequest, NextApiResponse } from "next";
import { NextRequest } from "next/server";
import * as cp from "node:child_process";
import { execSync } from "node:child_process";

const fastify = Fastify();
const router = new Router();

fastify.get("/dig", async (request: FastifyRequest, reply) => {
  const name = (request.query as { name: string }).name;
  return cp.execSync(`dig ${name}`).toString(); // expect: http_input
});

router.post("/trace", async (ctx) => {
  const host = ctx.request.body.host;
  ctx.body = execSync("traceroute " + host).toString(); // expect: http_input
});

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const out = cp.execSync(`whois ${req.query.domain}`); // expect: http_input
  res.status(200).send(out);
}

export async function GET(req: NextRequest) {
  const host = req.nextUrl.searchParams.get("host");
  const out = execSync(`nslookup ${host}`); // expect: http_input
  return new Response(out);
}
