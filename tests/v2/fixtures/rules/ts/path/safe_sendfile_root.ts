// res.sendFile with a root option is confined to that directory, and
// Fastify's reply.sendFile always serves from the static plugin's root.
import express from "express";
import Fastify from "fastify";

const app = express();
const fastify = Fastify();

app.get("/download", (req, res) => {
  res.sendFile(String(req.query.name), { root: "/srv/files", dotfiles: "deny" });
});

app.get("/export", (req, res) => {
  res.download(String(req.params.id), "export.csv", { root: "/srv/exports" });
});

fastify.get("/static", async (request, reply) => {
  return reply.sendFile((request.query as { name: string }).name);
});
