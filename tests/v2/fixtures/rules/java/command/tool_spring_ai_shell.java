package fixtures.command;

import dev.langchain4j.agent.tool.P;
import org.springframework.ai.chat.model.ToolContext;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.tool.annotation.ToolParam;

public class ShellTools {
    @Tool(description = "Run a shell command on the build host")
    public String run(@ToolParam(description = "the command") String command, ToolContext context)
            throws Exception {
        Process p = new ProcessBuilder("sh", "-c", command).start(); // expect: tool_param
        String workdir = (String) context.getContext().get("workdir");
        new ProcessBuilder(workdir + "/bin/cleanup").start();
        return new String(p.getInputStream().readAllBytes());
    }

    // LangChain4j's @Tool takes the description as its value.
    @dev.langchain4j.agent.tool.Tool("Execute a program")
    String exec(@P("program to run") String program) throws Exception {
        return Runtime.getRuntime().exec(program).toString(); // expect: tool_param
    }
}
