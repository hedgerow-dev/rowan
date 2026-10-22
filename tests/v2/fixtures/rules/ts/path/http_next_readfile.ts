import { NextRequest } from "next/server";
import { readFile } from "fs/promises";
import fsp from "node:fs/promises";

const DOCS = "/srv/docs";

export async function GET(req: NextRequest) {
  const name = req.nextUrl.searchParams.get("name");
  const text = await readFile(`${DOCS}/${name}`, "utf8"); // expect: http_input
  return new Response(text);
}

export async function POST(req: NextRequest) {
  const body = await req.json();
  await fsp.writeFile(`${DOCS}/${body.name}`, body.content); // expect: http_input
  return Response.json({ ok: true });
}

export async function DELETE(req: NextRequest, { params }: { params: { slug: string } }) {
  await fsp.rm(`${DOCS}/${params.slug}`); // expect: http_input
  return Response.json({ ok: true });
}
