"""CWE rule registry — central lookup for CWE descriptors."""

from sapilot.cwe._descriptor import CweDescriptor


# ── Built-in CWE definitions ──────────────────────────────────────
# Sources, sinks, and taint_propagators are used in two ways:
#   1) As hints in the LLM classification prompt (Stage 2)
#   2) As predicates for CodeQL QLL generation (Stage 3)
# The built-in set covers JDK stdlib, Jakarta EE servlets, and common
# third-party libraries (JSch, Thymeleaf, RESTEasy, Wicket, etc.).

_BUILTIN_CWES: dict[str, CweDescriptor] = {
    "022": CweDescriptor(
        cwe_id="022",
        name="Path Traversal",
        description="Path traversal via user-controlled file paths",
        long_description=(
            "A path traversal vulnerability allows an attacker to access files "
            "or directories outside the intended web root or directory, "
            "potentially reading sensitive data or writing malicious content."
        ),
        sources=[
            # ── JDK / Jakarta EE (SAPilot original) ────────────────
            {"package": "javax.servlet.http", "class": "HttpServletRequest",
             "method": "getParameter", "signature": "String getParameter(String name)"},
            {"package": "javax.servlet", "class": "ServletRequest",
             "method": "getParameter", "signature": "String getParameter(String name)"},
            # ──  ZipEntry.getName (zip-slip) ──────────────────
            {"package": "java.util.zip", "class": "ZipEntry",
             "method": "getName", "signature": "String getName()"},
        ],
        sinks=[
            # ── JDK file I/O (SAPilot original) ────────────────────
            {"package": "java.io", "class": "FileInputStream",
             "method": "FileInputStream", "signature": "FileInputStream(File file)"},
            {"package": "java.io", "class": "FileOutputStream",
             "method": "FileOutputStream", "signature": "FileOutputStream(File file)"},
            {"package": "java.io", "class": "FileWriter",
             "method": "FileWriter", "signature": "FileWriter(File file)"},
            {"package": "java.io", "class": "File",
             "method": "File", "signature": "File(String pathname)"},
            {"package": "java.io", "class": "InputStream",
             "method": "read", "signature": "int read(byte[] b, int off, int len)"},
            {"package": "java.io", "class": "File",
             "method": "length", "signature": "long length()"},
            {"package": "java.io", "class": "BufferedReader",
             "method": "readLine", "signature": "String readLine()"},
            {"package": "java.nio.file", "class": "Files",
             "method": "newInputStream", "signature": "InputStream newInputStream(Path path)"},
            {"package": "java.nio.file", "class": "Files",
             "method": "newOutputStream", "signature": "OutputStream newOutputStream(Path path)"},
            # ──  FileInputStream with sink_args ───────────────
            {"package": "java.io", "class": "FileInputStream",
             "method": "FileInputStream", "signature": "FileInputStream(File file)",
             "sink_args": ["file"]},
        ],
        taint_propagators=[
            # ── JDK (SAPilot original) ─────────────────────────────
            {"package": "java.lang", "class": "StringBuilder",
             "method": "append", "signature": "StringBuilder append(String str)"},
            # ──  URL & File constructors ──────────────────────
            {"package": "java.net", "class": "URL",
             "method": "URL", "signature": "URL(String url)"},
            {"package": "java.io", "class": "File",
             "method": "File", "signature": "File(String path)"},
        ],
    ),
    "078": CweDescriptor(
        cwe_id="078",
        name="OS Command Injection",
        description="OS command injection via untrusted input",
        long_description=(
            "OS command injection allows an attacker to execute arbitrary operating "
            "system commands on the server, typically leading to full compromise of "
            "the application and its data."
        ),
        sources=[
            # ── JDK / Jakarta EE (SAPilot original) ────────────────
            {"package": "javax.servlet.http", "class": "HttpServletRequest",
             "method": "getParameter", "signature": "String getParameter(String name)"},
            {"package": "javax.servlet", "class": "ServletRequest",
             "method": "getParameter", "signature": "String getParameter(String name)"},
            # ──  getCookies() ─────────────────────────────────
            {"package": "javax.servlet.http", "class": "HttpServletRequest",
             "method": "getCookies", "signature": "Cookie[] getCookies()"},
        ],
        sinks=[
            # ── JDK (SAPilot original) ─────────────────────────────
            {"package": "java.lang", "class": "Runtime",
             "method": "exec", "signature": "Process exec(String command)"},
            {"package": "java.lang", "class": "Runtime",
             "method": "exec", "signature": "Process exec(String[] cmdarray)"},
            {"package": "java.lang", "class": "ProcessBuilder",
             "method": "start", "signature": "Process start()"},
            # ──  JSch SSH command execution ───────────────────
            {"package": "com.jcraft.jsch", "class": "ChannelExec",
             "method": "setCommand", "signature": "void setCommand(String command)"},
        ],
    ),
    "079": CweDescriptor(
        cwe_id="079",
        name="Cross-Site Scripting (XSS)",
        description="Cross-site scripting via unvalidated input",
        long_description=(
            "Cross-site scripting (XSS) is an attack in which an attacker injects "
            "malicious executable scripts into the code of a trusted application, "
            "which are then delivered to other users."
        ),
        sources=[
            # ── JDK / Jakarta EE (SAPilot original) ────────────────
            {"package": "javax.servlet.http", "class": "HttpServletRequest",
             "method": "getParameter", "signature": "String getParameter(String name)"},
            {"package": "javax.servlet", "class": "ServletRequest",
             "method": "getParameter", "signature": "String getParameter(String name)"},
            # ──  RESTEasy request source ──────────────────────
            {"package": "org.jboss.resteasy.spi", "class": "HttpRequest",
             "method": "getDecodedFormParameters",
             "signature": "MultivaluedMap<String,String> getDecodedFormParameters()"},
        ],
        sinks=[
            # ── JDK / Jakarta EE (SAPilot original) ────────────────
            {"package": "javax.servlet.http", "class": "HttpServletResponse",
             "method": "getWriter", "signature": "PrintWriter getWriter()"},
            {"package": "javax.servlet", "class": "ServletResponse",
             "method": "getWriter", "signature": "PrintWriter getWriter()"},
            {"package": "javax.servlet.http", "class": "HttpServletResponse",
             "method": "sendError", "signature": "void sendError(int sc, String msg)"},
            {"package": "java.io", "class": "PrintWriter",
             "method": "println", "signature": "void println(String s)"},
            {"package": "java.io", "class": "PrintWriter",
             "method": "print", "signature": "void print(String s)"},
            # ──  Wicket / Thymeleaf XSS sinks ─────────────────
            {"package": "org.apache.wicket.core.request.handler",
             "class": "IPartialPageRequestHandler",
             "method": "appendJavaScript",
             "signature": "void appendJavaScript(CharSequence seq)"},
            {"package": "org.thymeleaf", "class": "TemplateEngine",
             "method": "process",
             "signature": "void process(String template, IContext context, Writer writer)"},
        ],
        taint_propagators=[
            {"package": "java.io", "class": "PrintWriter",
             "method": "print", "signature": "void print(String s)"},
            {"package": "java.io", "class": "PrintWriter",
             "method": "println", "signature": "void println(String s)"},
            {"package": "java.lang", "class": "StringBuilder",
             "method": "append", "signature": "StringBuilder append(String str)"},
        ],
    ),

}


class CweRegistry:
    """Central registry for CWE rule lookups."""

    def __init__(self):
        self._rules: dict[str, CweDescriptor] = dict(_BUILTIN_CWES)

    def get(self, cwe_id: str) -> CweDescriptor:
        """Look up a CWE descriptor by its numeric ID (e.g. '078')."""
        cwe_id = cwe_id.lstrip("CWE-").lstrip("cwe-")
        if cwe_id not in self._rules:
            raise KeyError(f"Unknown CWE: {cwe_id}. Available: {list(self._rules)}")
        return self._rules[cwe_id]

    def register(self, descriptor: CweDescriptor) -> None:
        """Register a new (or override an existing) CWE rule."""
        self._rules[descriptor.cwe_id] = descriptor

    def list_ids(self) -> list[str]:
        return sorted(self._rules)

    def list_all(self) -> list[CweDescriptor]:
        return [self._rules[k] for k in sorted(self._rules)]
