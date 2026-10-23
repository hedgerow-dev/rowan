package fixtures.command;

import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class NetToolsServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String host = request.getParameter("host");
        new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start(); // expect: http_input
        Runtime.getRuntime().exec("nslookup " + host); // expect: http_input

        String script = request.getHeader("X-Script");
        Runtime rt = Runtime.getRuntime();
        rt.exec(new String[] {"/bin/bash", "-c", script}); // expect: http_input
    }
}
