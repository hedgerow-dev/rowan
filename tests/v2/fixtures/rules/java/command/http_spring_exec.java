package fixtures.command;

import java.util.List;
import org.apache.commons.exec.CommandLine;
import org.springframework.web.bind.annotation.*;

@RestController
public class BuildController {
    record Job(String script) {}

    @GetMapping("/version/{tool}")
    public String version(@PathVariable String tool) throws Exception {
        new ProcessBuilder(tool, "--version").start(); // expect: http_input
        return "ok";
    }

    @GetMapping("/run")
    public String run(@RequestParam("cmdline") String cmdline) {
        CommandLine command = CommandLine.parse(cmdline); // expect: http_input
        return command.toString();
    }

    @PostMapping("/jobs")
    public void job(@RequestBody Job body, @RequestHeader(value = "X-Hook", required = false) String hook)
            throws Exception {
        new ProcessBuilder(List.of("cmd.exe", "/c", body.script())).start(); // expect: http_input
        ProcessBuilder pb = new ProcessBuilder();
        pb.command("bash", "-c", hook); // expect: http_input
        pb.start();
    }
}
