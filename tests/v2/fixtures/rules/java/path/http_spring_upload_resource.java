package fixtures.path;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class AttachmentController {
    private final ResourceLoader resourceLoader;

    AttachmentController(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
    }

    @PostMapping("/upload")
    public void upload(@RequestParam("file") MultipartFile file) throws Exception {
        File dest = new File("/srv/uploads", file.getOriginalFilename());
        file.transferTo(dest); // expect: http_input
        Files.copy(file.getInputStream(), Path.of("/srv/uploads/copies", file.getOriginalFilename())); // expect: http_input
    }

    @GetMapping("/attachments/{name}")
    public Resource attachment(@PathVariable String name) {
        return new FileSystemResource("/srv/uploads/" + name); // expect: http_input
    }

    @GetMapping("/templates")
    public Resource template(@RequestParam String location) {
        return resourceLoader.getResource(location); // expect: http_input
    }
}
