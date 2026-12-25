import axios from "axios";
import got from "got";
import https from "node:https";
import undici from "undici";

function validateUrl(url: string) {
  if (!url.startsWith("https://")) throw new Error("bad scheme");
}

function safeFetchManual(url: string) {
  validateUrl(url);
  return fetch(url, { redirect: "manual" });
}

function safeFetchError(url: string) {
  validateUrl(url);
  return fetch(url, { redirect: "error" });
}

function safeFetchOptsVar(url: string) {
  validateUrl(url);
  const opts = { redirect: "manual" as const };
  return fetch(url, opts);
}

function safeAxiosDisabled(url: string) {
  validateUrl(url);
  return axios.get(url, { maxRedirects: 0 });
}

function safeAxiosCreateDisabled(url: string) {
  validateUrl(url);
  const client = axios.create({ maxRedirects: 0 });
  return client.get(url);
}

function safeGotDisabled(url: string) {
  validateUrl(url);
  return got(url, { followRedirect: false });
}

function safeNodeHttps(url: string) {
  validateUrl(url);
  return https.get(url);
}

function safeUndiciRequest(url: string) {
  validateUrl(url);
  return undici.request(url);
}

function safeNoValidator(url: string) {
  return fetch(url);
}

function safeLiteralUrl(url: string) {
  validateUrl(url);
  return fetch("https://example.com");
}
