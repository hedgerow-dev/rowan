package fixtures.sql;

import java.util.concurrent.ExecutorService;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.client.RestTemplate;

// execute, update and query are common method names; these receivers are
// not databases.
public class NotADatabase {
    private ExecutorService executor;
    private RestTemplate restTemplate;
    private Cache cache;

    void handle(HttpServletRequest request) {
        String key = request.getParameter("key");
        executor.execute(() -> System.out.println(key));
        cache.update(key, "v");
        cache.query("prefix:" + key);
    }

    interface Cache {
        void update(String key, String value);
        Object query(String key);
    }
}
