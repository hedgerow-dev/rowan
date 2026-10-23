import express from "express";
import Handlebars from "handlebars";
import * as ejs from "ejs";
import pug from "pug";
import _ from "lodash";
import nunjucks from "nunjucks";

const app = express();
app.use(express.json());
const env = new nunjucks.Environment();

app.post("/preview/ejs", (req, res) => {
  res.send(ejs.render(req.body.template, { user: "demo" })); // expect: http_input
});

app.post("/preview/pug", (req, res) => {
  const fn = pug.compile(String(req.body.template)); // expect: http_input
  res.send(fn({}));
});

app.get("/greet", (req, res) => {
  const tpl = Handlebars.compile(`<h1>Hello ${req.query.name}</h1>`); // expect: http_input
  res.send(tpl({}));
});

app.post("/preview/lodash", (req, res) => {
  res.send(_.template(req.body.layout)({ title: "x" })); // expect: http_input
});

app.post("/preview/nunjucks", (req, res) => {
  res.send(env.renderString(req.body.source, {})); // expect: http_input
});
