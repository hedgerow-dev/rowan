package fixtures.ssrf;

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class PreviewServlet extends HttpServlet {
    private final HttpClient client = HttpClient.newHttpClient();

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        URL url = new URL(request.getParameter("url"));
        HttpURLConnection conn = (HttpURLConnection) url.openConnection(); // expect: http_input
        try (InputStream in = new URL(request.getHeader("X-Image")).openStream()) { // expect: http_input
            in.transferTo(response.getOutputStream());
        }
        HttpRequest req = HttpRequest.newBuilder()
            .uri(URI.create(request.getParameter("callback"))) // expect: http_input
            .build();
        client.send(req, HttpResponse.BodyHandlers.ofString());
    }
}
