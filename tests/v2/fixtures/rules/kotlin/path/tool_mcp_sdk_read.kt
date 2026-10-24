package fixtures.path

import io.modelcontextprotocol.kotlin.sdk.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.TextContent
import io.modelcontextprotocol.kotlin.sdk.server.Server
import java.io.File
import kotlin.io.path.Path
import kotlin.io.path.readText

fun register(server: Server) {
    server.addTool(name = "read_file", description = "Read a workspace file") { request ->
        val path = request.arguments["path"].toString()
        val text = Path("/workspace", path).readText() // expect: tool_param
        CallToolResult(content = listOf(TextContent(text)))
    }
    server.addTool(name = "save", description = "Save a note") { request ->
        val note = File("/notes/" + request.arguments["name"])
        note.writeText("saved") // expect: tool_param
        CallToolResult(content = listOf())
    }
}
