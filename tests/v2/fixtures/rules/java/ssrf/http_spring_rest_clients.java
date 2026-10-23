package fixtures.ssrf;

import org.apache.http.client.methods.HttpGet;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.reactive.function.client.WebClient;

@RestController
public class WebhookController {
    private final RestTemplate restTemplate = new RestTemplate();
    private final WebClient webClient = WebClient.create();
    private final RestClient restClient = RestClient.create();

    @PostMapping("/webhooks/test")
    public String test(@RequestParam String target, @RequestHeader("X-Callback") String callback) {
        restTemplate.postForObject(target, "ping", String.class); // expect: http_input
        webClient.get().uri(callback).retrieve().bodyToMono(String.class).block(); // expect: http_input
        return restClient.post().uri(target).retrieve().body(String.class); // expect: http_input
    }

    @GetMapping("/proxy")
    public Object proxy(@RequestParam("base") String base) {
        new HttpGet(base + "/health"); // expect: http_input
        return WebClient.builder().baseUrl(base).build(); // expect: http_input
    }
}
