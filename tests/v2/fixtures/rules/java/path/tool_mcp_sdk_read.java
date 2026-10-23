package fixtures.path;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import java.nio.file.Files;
import java.nio.file.Path;

public class McpFileServer {
    McpServerFeatures.SyncToolSpecification readFile(McpSchema.Tool tool) {
        return new McpServerFeatures.SyncToolSpecification(tool, (exchange, arguments) -> {
            Path path = Path.of("/workspace").resolve((String) arguments.get("path"));
            try {
                return new McpSchema.CallToolResult(Files.readString(path), false); // expect: tool_param
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
    }
}
