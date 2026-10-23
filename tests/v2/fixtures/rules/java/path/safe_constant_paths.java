package fixtures.path;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.servlet.http.HttpServletRequest;
import org.springframework.ai.tool.annotation.Tool;

public class ConstantPaths {
    void log(HttpServletRequest request) throws Exception {
        // The input is written into a fixed file, not used as its path.
        Files.writeString(Path.of("/var/log/app/access.log"), request.getParameter("q"));
        new File("/tmp/marker").delete();
        // Checks read nothing.
        boolean exists = new File(request.getParameter("f")).exists();
    }

    @Tool(description = "Count lines in the fixed report")
    long count(String ignored) throws Exception {
        return Files.lines(Path.of("/srv/report.txt")).count();
    }
}
