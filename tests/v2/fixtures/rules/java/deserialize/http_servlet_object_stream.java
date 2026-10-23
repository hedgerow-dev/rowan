package fixtures.deserialize;

import java.beans.XMLDecoder;
import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;
import java.util.Base64;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.apache.commons.lang3.SerializationUtils;

public class SessionServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        Object state = in.readObject(); // expect: http_input
        byte[] cookie = Base64.getDecoder().decode(request.getHeader("X-State"));
        Object restored = SerializationUtils.deserialize(cookie); // expect: http_input
        new XMLDecoder(new ByteArrayInputStream(request.getParameter("xml").getBytes())).readObject(); // expect: http_input
    }
}
