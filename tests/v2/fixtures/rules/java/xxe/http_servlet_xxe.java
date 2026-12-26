package fixtures.xxe;

import java.io.StringReader;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;
import org.dom4j.io.SAXReader;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

public class XmlImportServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String xml = request.getParameter("xml");

        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        db.parse(new InputSource(new StringReader(xml))); // expect: http_input

        SAXParserFactory spf = SAXParserFactory.newInstance();
        SAXParser sp = spf.newSAXParser();
        sp.parse(new InputSource(new StringReader(xml)), new DefaultHandler()); // expect: http_input

        XMLInputFactory xif = XMLInputFactory.newInstance();
        xif.createXMLStreamReader(new StringReader(xml)); // expect: http_input

        TransformerFactory tf = TransformerFactory.newInstance();
        Transformer transformer = tf.newTransformer();
        transformer.transform(new StreamSource(new StringReader(xml)), new StreamResult()); // expect: http_input

        SAXReader reader = new SAXReader();
        reader.read(new StringReader(xml)); // expect: http_input
    }
}
