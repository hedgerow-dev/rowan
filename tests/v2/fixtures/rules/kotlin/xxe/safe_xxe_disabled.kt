package fixtures.xxe

import java.io.StringReader
import javax.xml.XMLConstants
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
class SafeXmlController {
    @PostMapping("/doc")
    fun parseDoc(@RequestBody xml: String) {
        val dbf = DocumentBuilderFactory.newInstance()
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        dbf.newDocumentBuilder().parse(InputSource(StringReader(xml)))
    }

    @PostMapping("/sax")
    fun parseSax(@RequestBody xml: String) {
        val spf = SAXParserFactory.newInstance()
        spf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        spf.newSAXParser().parse(InputSource(StringReader(xml)), DefaultHandler())
    }

    @PostMapping("/stax")
    fun parseStax(@RequestBody xml: String) {
        val xif = XMLInputFactory.newInstance()
        xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)
        xif.createXMLStreamReader(StringReader(xml))
    }

    @PostMapping("/xslt")
    fun transform(@RequestBody xml: String) {
        val tf = TransformerFactory.newInstance()
        tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        tf.newTransformer().transform(StreamSource(StringReader(xml)), StreamResult())
    }

    @PostMapping("/dom4j")
    fun dom4j(@RequestBody xml: String) {
        val reader = SAXReader()
        reader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        reader.read(StringReader(xml))
    }
}
