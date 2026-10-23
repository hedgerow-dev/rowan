package fixtures.ssrf;

import org.springframework.ai.tool.annotation.Tool;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.reactive.function.client.WebClient;

// URI template variables are encoded into the path or query; they cannot
// change the host.
public class TemplateVariables {
    private final RestTemplate restTemplate = new RestTemplate();
    private final WebClient webClient = WebClient.create("https://api.example.com");

    @Tool(description = "Look up an order")
    String order(String orderId) {
        restTemplate.getForObject("https://api.example.com/orders/{id}", String.class, orderId);
        return webClient.get().uri("/orders/{id}", orderId).retrieve().bodyToMono(String.class).block();
    }
}
