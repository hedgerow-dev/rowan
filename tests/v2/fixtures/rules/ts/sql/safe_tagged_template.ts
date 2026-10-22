// Tagged templates bind their values.
import { NextRequest } from "next/server";
import { PrismaClient } from "@prisma/client";
import postgres from "postgres";

const prisma = new PrismaClient();
const sql = postgres();

export async function GET(req: NextRequest) {
  const name = req.nextUrl.searchParams.get("name");
  const rows = await prisma.$queryRaw`SELECT * FROM users WHERE name = ${name}`;
  const more = await sql`SELECT * FROM users WHERE name = ${name}`;
  return Response.json([rows, more]);
}
