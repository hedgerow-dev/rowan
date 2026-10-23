package fixtures.ssrf;

import org.jsoup.Jsoup;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.tool.annotation.ToolParam;
import org.springframework.web.client.RestTemplate;

public class WebTools {
    private final RestTemplate restTemplate;

    WebTools(RestTemplate restTemplate) {
        this.restTemplate = restTemplate;
    }

    @Tool(description = "Fetch a web page and return its text")
    public String fetchPage(@ToolParam(description = "page URL") String url) throws Exception {
        return Jsoup.connect(url).get().text(); // expect: tool_param
    }

    @Tool(description = "Call a JSON API")
    public String callApi(String endpoint) {
        return restTemplate.getForObject(endpoint, String.class); // expect: tool_param
    }
}
