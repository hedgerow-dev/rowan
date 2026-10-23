package fixtures.command;

import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.*;

@RestController
public class ProcessControl {
    void kill(HttpServletRequest request) throws Exception {
        Runtime.getRuntime().exec("kill -9 " + Integer.parseInt(request.getParameter("pid")));
        new ProcessBuilder("sh", "-c", "sleep " + Long.parseLong(request.getParameter("secs"))).start();
    }

    // A number-typed parameter cannot carry a payload.
    @GetMapping("/listen/{port}")
    void listen(@PathVariable int port, @RequestParam Long timeout) throws Exception {
        Runtime.getRuntime().exec("nc -l " + port + " -w " + timeout);
    }
}
