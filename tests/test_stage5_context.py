"""Tests for compact Stage 5 verification context."""

from sapilot.pipeline._dynamic_verification import build_compact_stage5_context
from sapilot._state import ChainRecord


def test_build_compact_stage5_context_preserves_verification_signals(tmp_path):
    source_file = "src/main/java/com/example/VulnController.java"
    sink_file = "src/main/java/com/example/Sink.java"
    (tmp_path / "src/main/java/com/example").mkdir(parents=True)
    (tmp_path / source_file).write_text(
        "\n".join(
            [
                "class VulnController {",
                "  void doGet(Request req) {",
                "    String value = req.getParameter(\"name\");",
                "    Sink.render(value);",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / sink_file).write_text(
        "\n".join(
            [
                "class Sink {",
                "  static void render(String value) {",
                "    writer.println(value);",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    path = [
        {"file": source_file, "line": 3, "message": "getParameter(...) : String"},
    ]
    path.extend(
        {"file": source_file, "line": 4, "message": f"propagation {idx}"}
        for idx in range(12)
    )
    path.append({"file": sink_file, "line": 3, "message": "value"})
    chain = ChainRecord(
        source={"api_name": "Request.getParameter", "file": source_file, "line": 3},
        sink={"api_name": "PrintWriter.println", "file": sink_file, "line": 3},
        path=path,
        cwe_id="079",
        harm_score=8.5,
        poc_draft="Send name=<script>alert(1)</script>.",
        is_vulnerable=True,
        poc_plan="Use the HTTP parameter name and check reflected script output.",
        record_id="chain-ctx",
    )
    long_report = (
        "# Chain\n"
        "- **Explanation**: Reflected output reaches println unsanitized.\n"
        "## Reproducible PoC\n"
        "GET /vuln?name=<script>alert(1)</script>\n"
        "## Noise\n"
        + ("full verbose report line\n" * 1000)
    )

    context = build_compact_stage5_context(
        chain=chain,
        plan={"priority_label": "High", "verification_priority": 75},
        stage4_report=long_report,
        project_path=tmp_path,
    )

    # Full report is passed through unchanged; enrichments (snippets, hints) appended
    assert len(context) >= len(long_report),         f"Output ({len(context)}) should not be smaller than input ({len(long_report)})"
    assert long_report in context, "Full Stage 4 report must be preserved verbatim"
    assert "Reflected output reaches println unsanitized." in context
    assert "Send name=<script>alert(1)</script>." in context
    assert "String value = req.getParameter" in context
    assert "writer.println(value)" in context


def test_build_compact_stage5_context_includes_spring_route_hints(tmp_path):
    source_file = "src/main/java/com/example/FileUpload.java"
    (tmp_path / "src/main/java/com/example").mkdir(parents=True)
    (tmp_path / source_file).write_text(
        "\n".join(
            [
                "package com.example;",
                "import org.springframework.web.bind.annotation.*;",
                "import org.springframework.web.multipart.MultipartFile;",
                "@Controller",
                "@RequestMapping(\"/file\")",
                "class FileUpload {",
                "  @PostMapping(\"/upload\")",
                "  String upload(@RequestParam(\"file\") MultipartFile file) {",
                "    Path path = Paths.get(\"/tmp/\" + file.getOriginalFilename());",
                "    Files.write(path, file.getBytes());",
                "    return \"ok\";",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    chain = ChainRecord(
        source={"api_name": "MultipartFile.getOriginalFilename", "file": source_file, "line": 9},
        sink={"api_name": "Files.write", "file": source_file, "line": 10},
        path=[
            {"file": source_file, "line": 9, "message": "getOriginalFilename"},
            {"file": source_file, "line": 10, "message": "path"},
        ],
        cwe_id="022",
        harm_score=8.0,
        poc_draft="Upload filename ../../evil.txt.",
        is_vulnerable=True,
        record_id="route-chain",
    )

    context = build_compact_stage5_context(
        chain=chain,
        plan={"priority_label": "High", "verification_priority": 100},
        stage4_report="## Reproducible PoC\nUpload ../../evil.txt\n",
        project_path=tmp_path,
    )

    assert "Likely HTTP route: POST /file/upload" in context
    assert "## Allowed Success Routes" in context
    assert "- /file/upload" in context
    assert "Use this method and route for the exploit request" in context
    assert "Multipart file fields: file (variable file)" in context
    assert "## Verification Constraints" in context
    assert "Payload shape: multipart/form-data upload." in context
    assert "Filename attack surface: MultipartFile.getOriginalFilename()." in context
    assert "Expected write base/path prefix: /tmp/" in context


def test_build_compact_stage5_context_uses_enclosing_request_mapping(tmp_path):
    source_file = "src/main/java/com/example/RceController.java"
    (tmp_path / "src/main/java/com/example").mkdir(parents=True)
    (tmp_path / source_file).write_text(
        "\n".join(
            [
                "package com.example;",
                "import org.springframework.web.bind.annotation.*;",
                "@RestController",
                "@RequestMapping(\"/rce\")",
                "class RceController {",
                "  @RequestMapping(\"/exec\")",
                "  String exec(@RequestParam(\"cmd\") String cmd) {",
                "    return Runtime.getRuntime().exec(cmd).toString();",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    chain = ChainRecord(
        source={"api_name": "RequestParam", "file": source_file, "line": 7},
        sink={"api_name": "Runtime.exec", "file": source_file, "line": 8},
        path=[
            {"file": source_file, "line": 7, "message": "cmd"},
            {"file": source_file, "line": 8, "message": "exec"},
        ],
        cwe_id="078",
        harm_score=9.0,
        poc_draft="Send cmd=id.",
        is_vulnerable=True,
        record_id="request-mapping-chain",
    )

    context = build_compact_stage5_context(
        chain=chain,
        plan={"priority_label": "High", "verification_priority": 100},
        stage4_report="## Reproducible PoC\nGET /rce/exec?cmd=id\n",
        project_path=tmp_path,
    )

    assert "Likely HTTP route: HTTP /rce/exec" in context
    assert "/exec/exec" not in context
    assert "Request parameter names: cmd" in context


def test_build_compact_stage5_context_handles_request_mapping_value(tmp_path):
    source_file = "src/main/java/com/example/CookieController.java"
    (tmp_path / "src/main/java/com/example").mkdir(parents=True)
    (tmp_path / source_file).write_text(
        "\n".join(
            [
                "package com.example;",
                "import org.springframework.web.bind.annotation.*;",
                "@Controller",
                "@RequestMapping(value = \"/cookie\")",
                "class CookieController {",
                "  @RequestMapping(value = \"/vuln02\")",
                "  String vuln02(@CookieValue(\"token\") String token) {",
                "    return \"<script>\" + token + \"</script>\";",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    chain = ChainRecord(
        source={"api_name": "CookieValue", "file": source_file, "line": 7},
        sink={"api_name": "String.concat", "file": source_file, "line": 8},
        path=[
            {"file": source_file, "line": 7, "message": "token"},
            {"file": source_file, "line": 8, "message": "render"},
        ],
        cwe_id="079",
        harm_score=8.0,
        poc_draft="Send script in cookie token.",
        is_vulnerable=True,
        record_id="request-mapping-value-chain",
    )

    context = build_compact_stage5_context(
        chain=chain,
        plan={"priority_label": "High", "verification_priority": 100},
        stage4_report="## Reproducible PoC\nGET /cookie/vuln02\n",
        project_path=tmp_path,
    )

    assert "Likely HTTP route: HTTP /cookie/vuln02" in context
    assert "/vuln02/vuln02" not in context


def test_build_compact_stage5_context_extracts_upload_validation_constraints(tmp_path):
    source_file = "src/main/java/com/example/FileUpload.java"
    (tmp_path / "src/main/java/com/example").mkdir(parents=True)
    (tmp_path / source_file).write_text(
        "\n".join(
            [
                "package com.example;",
                "import org.springframework.web.bind.annotation.*;",
                "import org.springframework.web.multipart.MultipartFile;",
                "import javax.imageio.ImageIO;",
                "@Controller",
                "@RequestMapping(\"/file\")",
                "class FileUpload {",
                "  private static String UPLOADED_FOLDER = \"/tmp/\";",
                "  @PostMapping(\"/upload/picture\")",
                "  String uploadPicture(@RequestParam(\"file\") MultipartFile multifile) {",
                "    if (multifile.isEmpty()) { return \"empty\"; }",
                "    String fileName = multifile.getOriginalFilename();",
                "    String[] picSuffixList = {\".jpg\", \".png\", \".jpeg\"};",
                "    String mimeType = multifile.getContentType();",
                "    String[] mimeTypeBlackList = {\"text/html\", \"application/xml\"};",
                "    boolean isImageFlag = ImageIO.read(tmpFile) != null;",
                "    Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());",
                "    Files.write(path, multifile.getBytes());",
                "    return \"Upload success\";",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    chain = ChainRecord(
        source={"api_name": "MultipartFile.getOriginalFilename", "file": source_file, "line": 10},
        sink={"api_name": "Files.write", "file": source_file, "line": 18},
        path=[
            {"file": source_file, "line": 12, "message": "getOriginalFilename"},
            {"file": source_file, "line": 17, "message": "path"},
        ],
        cwe_id="022",
        harm_score=8.0,
        poc_draft="Upload filename ../../poc.jpg.",
        is_vulnerable=True,
        record_id="picture-chain",
    )

    context = build_compact_stage5_context(
        chain=chain,
        plan={"priority_label": "High", "verification_priority": 100},
        stage4_report="## Reproducible PoC\nUpload ../../poc.jpg\n",
        project_path=tmp_path,
    )

    assert "Likely HTTP route: POST /file/upload/picture" in context
    assert "Multipart field names: file" in context
    assert "Allowed filename extensions observed: .jpeg, .jpg, .png" in context
    assert "MIME/content-type checks observed: application/xml, text/html" in context
    assert "uploaded bytes must be a real image" in context
    assert "valid 1x1 PNG/JPEG" in context
    assert "Expected artifact: choose a traversal filename" in context


def test_build_compact_stage5_context_includes_form_and_auth_hints(tmp_path):
    source_file = "src/main/java/com/example/FileUpload.java"
    resource_dir = tmp_path / "src/main/resources"
    (tmp_path / "src/main/java/com/example").mkdir(parents=True)
    resource_dir.mkdir(parents=True)
    (tmp_path / source_file).write_text(
        "\n".join(
            [
                "package com.example;",
                "import org.springframework.web.bind.annotation.*;",
                "import org.springframework.web.multipart.MultipartFile;",
                "@Controller",
                "@RequestMapping(\"/file\")",
                "class FileUpload {",
                "  @GetMapping(\"/\")",
                "  String index() {",
                "    return \"upload\";",
                "  }",
                "  @PostMapping(\"/upload\")",
                "  String upload(@RequestParam(\"file\") MultipartFile file) {",
                "    Path path = Paths.get(\"/tmp/\" + file.getOriginalFilename());",
                "    Files.write(path, file.getBytes());",
                "    return \"ok\";",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    (resource_dir / "application.properties").write_text(
        "\n".join(
            [
                "app.security.csrf.enabled = true",
                "app.security.csrf.method = POST",
                "app.security.csrf.exclude.url = /public/**",
            ]
        ),
        encoding="utf-8",
    )
    (resource_dir / "create_db.sql").write_text(
        "INSERT INTO users VALUES (1, 'admin', 'admin123');",
        encoding="utf-8",
    )

    chain = ChainRecord(
        source={"api_name": "MultipartFile.getOriginalFilename", "file": source_file, "line": 13},
        sink={"api_name": "Files.write", "file": source_file, "line": 14},
        path=[
            {"file": source_file, "line": 13, "message": "getOriginalFilename"},
            {"file": source_file, "line": 14, "message": "path"},
        ],
        cwe_id="022",
        harm_score=8.0,
        poc_draft="Upload filename ../../evil.txt.",
        is_vulnerable=True,
        record_id="auth-route-chain",
    )

    context = build_compact_stage5_context(
        chain=chain,
        plan={"priority_label": "High", "verification_priority": 100},
        stage4_report="## Reproducible PoC\nUpload ../../evil.txt\n",
        project_path=tmp_path,
    )

    assert "Likely HTTP route: POST /file/upload" in context
    assert "Related GET/form routes: /file (returns upload)" in context
    assert "CSRF protection appears enabled" in context
    assert "CSRF excluded URL patterns: /public/**" in context
    assert "Candidate seed credentials found in project data: admin/admin123" in context
    assert "authenticate first and preserve session cookies" in context


class TestMakeEndpointHints:
    """Verify endpoint hints extraction provides structured data."""

    def test_basic_structure(self, tmp_path):
        from sapilot.pipeline._dynamic_verification import _make_endpoint_hints
        project = tmp_path
        source_file = "src/main/java/com/app/Servlet.java"
        sink_file = "src/main/java/com/app/Sink.java"

        chain = ChainRecord(
            source={"api_name": "getParameter", "file": source_file, "line": 15},
            sink={"api_name": "readFile", "file": sink_file, "line": 42},
            path=[
                {"file": source_file, "line": 15, "message": "getParameter"},
                {"file": sink_file, "line": 42, "message": "readFile"},
            ],
            cwe_id="022",
        )
        hints = _make_endpoint_hints(chain, project)
        assert isinstance(hints, dict)
        assert "route_hints" in hints
        assert "allowed_routes" in hints
        assert "source_location" in hints
        assert "sink_location" in hints
        assert hints["source_location"]["file"] == source_file
        assert hints["source_location"]["line"] == 15

    def test_handles_null_project_path(self):
        from sapilot.pipeline._dynamic_verification import _make_endpoint_hints
        chain = ChainRecord(
            source={"api_name": "get", "file": "A.java", "line": 1},
            sink={"api_name": "set", "file": "B.java", "line": 2},
            path=[],
            cwe_id="079",
        )
        hints = _make_endpoint_hints(chain, None)
        assert isinstance(hints, dict)
        assert "route_hints" in hints
        assert isinstance(hints.get("allowed_routes"), list)
