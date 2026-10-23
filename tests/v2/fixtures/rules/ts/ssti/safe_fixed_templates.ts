import express from "express";
import Handlebars from "handlebars";
import * as ejs from "ejs";
import nunjucks from "nunjucks";

const app = express();
const greeting = Handlebars.compile("<h1>Hello {{name}}</h1>");

app.get("/greet", (req, res) => {
  res.send(greeting({ name: req.query.name }));
});

app.get("/ejs", (req, res) => {
  res.send(ejs.render("<p><%= q %></p>", { q: req.query.q }));
});

app.get("/view", (req, res) => {
  res.render("profile", { user: req.query.user });
});

app.get("/page", (req, res) => {
  res.send(nunjucks.render("page.njk", { title: req.query.title }));
});

app.get("/file", (req, res) => {
  ejs.renderFile("views/item.ejs", { id: req.query.id }, (err, html) => res.send(html));
});
