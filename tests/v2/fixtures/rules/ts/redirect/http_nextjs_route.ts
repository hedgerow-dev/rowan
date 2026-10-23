import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest) {
  const next = request.nextUrl.searchParams.get("next") ?? "/";
  return NextResponse.redirect(new URL(next, request.url)); // expect: http_input
}

export async function POST(request: NextRequest) {
  const form = await request.formData();
  return Response.redirect(String(form.get("returnTo")), 303); // expect: http_input
}
