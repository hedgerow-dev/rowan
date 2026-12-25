import axios from "axios";
import got from "got";

function validateUrl(url: string) {
  if (!url.startsWith("https://")) throw new Error("bad scheme");
}

async function fetchDefault(url: string) {
  await validateUrl(url);
  return fetch(url); // expect: check
}

function fetchHeaders(url: string) {
  validateUrl(url);
  return fetch(url, { headers: { Accept: "text/plain" } }); // expect: check
}

function fetchFollow(url: string) {
  validateUrl(url);
  return fetch(url, { redirect: "follow" }); // expect: check
}

function fetchAxios(url: string) {
  validateUrl(url);
  return axios.get(url); // expect: check
}

function fetchAxiosInstance(url: string) {
  validateUrl(url);
  const client = axios.create({ timeout: 1000 });
  return client.get(url); // expect: check
}

function fetchGot(url: string) {
  validateUrl(url);
  return got(url); // expect: check
}

const fetchArrow = async (url: string) => {
  await validateUrl(url);
  return fetch(url); // expect: check
};

async function fetchIfNotSafe(url: string) {
  if (!(await isSafeUrl(url))) {
    throw new Error("blocked");
  }
  return fetch(url); // expect: check
}

function fetchUnrelatedManualOpts(url: string, other: string) {
  validateUrl(url);
  const opts = { redirect: "manual" as const };
  fetch(other, opts);
  return fetch(url); // expect: check
}

function axiosUnrelatedMaxZero(url: string, other: string) {
  validateUrl(url);
  const safe = { maxRedirects: 0 };
  axios.get(other, safe);
  return axios.get(url); // expect: check
}

function gotUnrelatedFollowFalse(url: string, other: string) {
  validateUrl(url);
  const safe = { followRedirect: false };
  got(other, safe);
  return got(url); // expect: check
}
