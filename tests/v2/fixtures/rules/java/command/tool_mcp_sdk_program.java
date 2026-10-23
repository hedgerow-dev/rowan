package fixtures.command;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import java.util.Map;

public class McpShellServer {
    McpServerFeatures.SyncToolSpecification launcher(McpSchema.Tool tool) {
        return new McpServerFeatures.SyncToolSpecification(tool, (exchange, args) -> {
            String program = (String) args.get("program");
            try {
                new ProcessBuilder(program, "--help").start(); // expect: tool_param
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
            return new McpSchema.CallToolResult("started", false);
        });
    }

    McpServerFeatures.SyncToolSpecification shell(McpSchema.Tool tool) {
        return McpServerFeatures.SyncToolSpecification.builder()
            .tool(tool)
            .callHandler((exchange, request) -> {
                Map<String, Object> args = request.arguments();
                try {
                    Runtime.getRuntime().exec(new String[] {"sh", "-c", (String) args.get("script")}); // expect: tool_param
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
                return new McpSchema.CallToolResult("done", false);
            })
            .build();
    }
}
