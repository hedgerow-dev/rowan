package fixtures.sql;

import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import java.sql.Connection;

public class McpDatabaseServer {
    private Connection connection;

    McpSyncServer build(McpServer.SyncSpecification spec, McpSchema.Tool tool) {
        return spec.toolCall(tool, (exchange, request) -> {
            String table = (String) request.arguments().get("table");
            try {
                connection.createStatement().executeQuery("SELECT * FROM " + table); // expect: tool_param
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
            return new McpSchema.CallToolResult("ok", false);
        }).build();
    }

    McpSchema.CallToolResult handle(CallToolRequest request) throws Exception {
        String where = (String) request.arguments().get("where");
        connection.prepareStatement("DELETE FROM cache WHERE " + where).executeUpdate(); // expect: tool_param
        return new McpSchema.CallToolResult("ok", false);
    }
}
