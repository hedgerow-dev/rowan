package fixtures.ssrf;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import okhttp3.OkHttpClient;
import okhttp3.Request;

public class McpFetchServer {
    private final OkHttpClient http = new OkHttpClient();

    McpServerFeatures.SyncToolSpecification fetch(McpSchema.Tool tool) {
        return McpServerFeatures.SyncToolSpecification.builder()
            .tool(tool)
            .callHandler((exchange, request) -> {
                String url = (String) request.arguments().get("url");
                Request req = new Request.Builder().url(url).build(); // expect: tool_param
                try {
                    return new McpSchema.CallToolResult(http.newCall(req).execute().body().string(), false);
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            })
            .build();
    }
}
