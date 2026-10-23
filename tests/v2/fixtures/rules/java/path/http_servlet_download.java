package fixtures.path;

import java.io.File;
import java.io.FileInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class DownloadServlet extends HttpServlet {
    private static final Path BASE = Paths.get("/srv/files");

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("file");
        Path path = BASE.resolve(name);
        Files.copy(path, response.getOutputStream()); // expect: http_input
        try (FileInputStream in = new FileInputStream(new File("/srv/files", name))) { // expect: http_input
            in.transferTo(response.getOutputStream());
        }
    }

    @Override
    protected void doDelete(HttpServletRequest request, HttpServletResponse response) throws Exception {
        File target = new File("/srv/files/" + request.getHeader("X-File"));
        target.delete(); // expect: http_input
        Files.deleteIfExists(Paths.get("/srv/cache", request.getParameter("key"))); // expect: http_input
    }
}
