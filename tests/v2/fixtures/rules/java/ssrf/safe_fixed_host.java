package fixtures.ssrf;

import java.net.URL;
import java.util.UUID;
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
        String base = System.getenv("API_BASE");
        restTemplate.getForObject(base + "/v1/" + id, String.class);
        restTemplate.getForObject(String.format("%s/v1/%s", base, id), String.class);
        restTemplate.getForObject(UUID.fromString(id).toString(), String.class);
        restTemplate.getForObject(String.valueOf(Integer.parseInt(id)), String.class);
        // A path on a client with a base URL keeps the host.
        return github.get().uri("/repos/" + repo).retrieve().bodyToMono(String.class).block();
    }
}
