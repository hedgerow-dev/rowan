package fixtures.xxe

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import java.io.StringReader
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.SAXParserFactory
import javax.xml.stream.XMLInputFactory
import javax.xml.transform.TransformerFactory
import javax.xml.transform.stream.StreamResult
import javax.xml.transform.stream.StreamSource
import org.dom4j.io.SAXReader
import org.springframework.web.bind.annotation.*
import org.xml.sax.InputSource
import org.xml.sax.helpers.DefaultHandler

@RestController
class XmlController {
    @PostMapping("/doc")
    fun parseDoc(@RequestBody xml: String) {
        val dbf = DocumentBuilderFactory.newInstance()
        val db = dbf.newDocumentBuilder()
        db.parse(InputSource(StringReader(xml))) // expect: http_input
    }

    @PostMapping("/sax")
    fun parseSax(@RequestBody xml: String) {
        val spf = SAXParserFactory.newInstance()
        val sp = spf.newSAXParser()
        sp.parse(InputSource(StringReader(xml)), DefaultHandler()) // expect: http_input
    }

    @PostMapping("/stax")
    fun parseStax(@RequestBody xml: String) {
        val xif = XMLInputFactory.newInstance()
        xif.createXMLStreamReader(StringReader(xml)) // expect: http_input
    }

    @PostMapping("/xslt")
    fun transform(@RequestBody xml: String) {
        val tf = TransformerFactory.newInstance()
        tf.newTransformer().transform(StreamSource(StringReader(xml)), StreamResult()) // expect: http_input
    }

    @PostMapping("/dom4j")
    fun dom4j(@RequestBody xml: String) {
        val reader = SAXReader()
        reader.read(StringReader(xml)) // expect: http_input
    }
}
