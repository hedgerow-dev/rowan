package fixtures.command;

import java.util.List;
import javax.servlet.http.HttpServletRequest;
import org.springframework.ai.tool.annotation.Tool;

// Input as a later argument of a fixed program, with no shell, is argument
// injection (CWE-88), not reported by this class.
public class FixedPrograms {
    void history(HttpServletRequest request) throws Exception {
        String author = request.getParameter("author");
        new ProcessBuilder("git", "log", "--author", author).start();
        new ProcessBuilder(List.of("ping", "-c", "1", request.getParameter("host"))).start();
        Runtime.getRuntime().exec(new String[] {"ls", request.getParameter("dir")});
        ProcessBuilder pb = new ProcessBuilder();
        pb.command("grep", request.getParameter("pattern"), "/var/log/app.log");
    }

    @Tool(description = "Search the logs")
    String grep(String pattern) throws Exception {
        return new ProcessBuilder("grep", "-r", pattern, "/var/log").start().toString();
    }
}
