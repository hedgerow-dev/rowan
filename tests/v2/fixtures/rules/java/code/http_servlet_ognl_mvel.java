package fixtures.code;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import ognl.Ognl;
import ognl.OgnlContext;
import org.mvel2.MVEL;

public class FilterServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        Map<String, Object> vars = new HashMap<>();
        try {
            String path = request.getParameter("path");
            Object value = Ognl.getValue(path, new OgnlContext(), vars); // expect: http_input
            Object tree = Ognl.parseExpression(request.getHeader("X-Select")); // expect: http_input

            String filter = request.getParameter("filter");
            Object kept = MVEL.eval(filter, vars); // expect: http_input
            response.getWriter().print(value + " " + tree + " " + kept);
        } catch (Exception e) {
            throw new IOException(e);
        }
    }
}
