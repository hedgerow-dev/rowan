import sql from "mssql";
import { Request as TediousRequest } from "tedious";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";

export class HelperWithoutSchema {
  async run(params: { id: string }) {
    const pool = await sql.connect({});
    return pool.request().query(`SELECT * FROM users WHERE id = '${params.id}'`);
  }
}

export class SafeQueryTool {
  inputSchema = { type: "object", properties: { id: { type: "number" } } };

  async run(params: { id: number; url: string }) {
    void Server;
    void TediousRequest;
    await fetch(new Request(params.url, { method: "GET" }));
    const pool = await sql.connect({});
    const request = pool.request();
    request.input("id", sql.Int, params.id);
    return request.query("SELECT * FROM users WHERE id = @id");
  }
}
