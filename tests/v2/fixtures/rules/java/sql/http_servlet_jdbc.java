package fixtures.sql;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.sql.DataSource;

public class AccountServlet extends HttpServlet {
    private DataSource dataSource;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        try (Connection conn = dataSource.getConnection()) {
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery("SELECT * FROM accounts WHERE name = '" + name + "'"); // expect: http_input
            conn.createStatement().execute("DELETE FROM sessions WHERE token = '" + request.getHeader("X-Token") + "'"); // expect: http_input
            conn.prepareStatement("SELECT * FROM audit WHERE actor = '" + name + "'").executeQuery(); // expect: http_input
            stmt.addBatch("UPDATE accounts SET seen = 1 WHERE name = '" + name + "'"); // expect: http_input
        }
    }
}
