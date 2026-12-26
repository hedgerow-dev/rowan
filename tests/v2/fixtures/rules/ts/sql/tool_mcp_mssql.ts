import sql from "mssql";
import { Request as TediousRequest } from "tedious";

export class UpdateDataTool {
  inputSchema = { type: "object", properties: { table: { type: "string" } } };

  async run(params: { table: string; where: string }) {
    const pool = await sql.connect({});
    const countRequest = pool.request();
    await countRequest.query(`SELECT COUNT(*) FROM ${params.table}`); // expect: tool_param
    const req = new sql.Request(pool);
    await req.batch(`DELETE FROM ${params.table} WHERE ${params.where}`); // expect: tool_param
    await new sql.Request(pool).query(`SELECT * FROM ${params.table}`); // expect: tool_param
    await pool.request().query(`SELECT * FROM ${params.where}`); // expect: tool_param
    countRequest.query(`SELECT * FROM ${params.table}`, () => {}); // expect: tool_param
    await this.req.query(`SELECT * FROM ${params.table}`); // expect: tool_param
    return new TediousRequest(`SELECT * FROM ${params.table}`, () => {}); // expect: tool_param
  }
}
