package fixtures.ssrf;

import java.net.URL;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.reactive.function.client.WebClient;

@RestController
public class FixedHostController {
    private static final String API = "https://api.example.com/v1/";
    private final RestTemplate restTemplate = new RestTemplate();
    private final WebClient github = WebClient.builder().baseUrl("https://api.github.com").build();

    @GetMapping("/users/{id}")
    public String user(@PathVariable String id, @RequestParam String repo) throws Exception {
        restTemplate.getForObject("https://api.example.com/users/" + id, String.class);
        restTemplate.getForObject(API + id, String.class);
        new URL(String.format("https://api.example.com/search?q=%s", repo)).openConnection();
        // A path on a client with a base URL keeps the host.
        return github.get().uri("/repos/" + repo).retrieve().bodyToMono(String.class).block();
    }
}
