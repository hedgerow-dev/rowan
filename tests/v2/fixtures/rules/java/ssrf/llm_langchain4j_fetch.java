package fixtures.ssrf;

import dev.langchain4j.model.chat.ChatLanguageModel;
import java.net.URL;
import org.springframework.web.client.RestTemplate;

public class CitationFetcher {
    private final ChatLanguageModel model;
    private final RestTemplate restTemplate;

    CitationFetcher(ChatLanguageModel model, RestTemplate restTemplate) {
        this.model = model;
        this.restTemplate = restTemplate;
    }

    String verify(String claim) throws Exception {
        String citation = model.generate("Give one source URL for: " + claim);
        new URL(citation).openConnection().connect(); // expect: llm_output
        return restTemplate.getForObject(citation, String.class); // expect: llm_output
    }
}
