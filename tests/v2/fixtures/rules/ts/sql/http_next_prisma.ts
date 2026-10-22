import { NextRequest } from "next/server";
import { PrismaClient } from "@prisma/client";
import { Sequelize } from "sequelize";

const prisma = new PrismaClient();
const sequelize = new Sequelize("sqlite::memory:");

export async function GET(req: NextRequest) {
  const name = req.nextUrl.searchParams.get("name");
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${name}'`); // expect: http_input
  return Response.json(rows);
}

export async function POST(req: NextRequest) {
  const body = await req.json();
  await prisma.$executeRawUnsafe("DELETE FROM sessions WHERE user = '" + body.user + "'"); // expect: http_input
  const [rows] = await sequelize.query(`SELECT * FROM audit WHERE actor = '${body.user}'`); // expect: http_input
  return Response.json(rows);
}
