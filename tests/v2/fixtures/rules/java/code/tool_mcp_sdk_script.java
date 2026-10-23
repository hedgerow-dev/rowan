package fixtures.code;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;

public class McpScriptServer {
    private final ScriptEngine engine = new ScriptEngineManager().getEngineByName("nashorn");

    McpServerFeatures.SyncToolSpecification runner(McpSchema.Tool tool) {
        return new McpServerFeatures.SyncToolSpecification(tool, (exchange, args) -> {
            String code = (String) args.get("code");
            try {
                Object out = engine.eval(code); // expect: tool_param
                return new McpSchema.CallToolResult(String.valueOf(out), false);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
    }
}
