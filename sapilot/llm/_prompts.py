"""Prompt templates and CWE descriptions for Stage 2 LLM API Classification.

All prompt text is original. CWE descriptions are hardcoded, referencing
official CWE definitions, with added "Sources are... / Sinks are..." guiding
sentences to orient the LLM for the classification task.

This module has no dependencies on other SAPilot modules — it can be
imported and tested in isolation.
"""

# ── System Prompt (constant, CWE-agnostic) ─────────────────────────

SYSTEM_PROMPT = """\
You are a security analyst specialized in static application security testing (SAST).
Your task is to classify Java API methods and web boundary records according
to their role in a specific vulnerability type (CWE).

For each API, determine whether it acts as one of:
- source: a point where untrusted user input enters the system
- sink: a point where tainted data reaches a sensitive operation
- taint_propagator: an API that passes tainted data from input to output
  without sanitization
- irrelevant: none of the above

For sink APIs, also identify which specific parameter(s) receive the tainted
data (sink_args). Use the parameter variable names from the signature.
Classify APIs for the requested CWE only. If an API is dangerous but belongs
to a different weakness class, mark it irrelevant for this batch.
Records whose kind is web_entry_param represent framework-bound request
parameters, such as Spring MVC controller method parameters. Treat them as
sources when user-controlled request data could enter through that parameter.
Records whose kind is web_response_return represent framework-serialized HTTP
response values, such as Spring MVC @ResponseBody return sites. Treat them as
sinks for browser-delivered weaknesses such as XSS when tainted data could be
returned to a client.

Respond with a JSON object using this exact schema:
{
  "classifications": [
    {
      "api_name": "<full API name from the input>",
      "role": "source" | "sink" | "taint_propagator" | "irrelevant",
      "confidence": <float 0.0-1.0>,
      "reasoning": "<brief reasoning in one sentence>",
      "sink_args": ["<param_name>", ...] | []
    }
  ]
}
"""

USER_PROMPT_TEMPLATE = """\
Vulnerability context:
  CWE-{cwe_id}: {cwe_name}
  Description: {cwe_description}

Known {cwe_name} source APIs:
{known_sources}

Known {cwe_name} sink APIs:
{known_sinks}

Known {cwe_name} taint propagator APIs:
{known_propagators}

Classify the following Java API methods or web boundary records
(batch {batch_index}/{total_batches}):

ApiName,Kind,Location,Package,Class,Method,Signature,ReturnType,Parameters
{api_rows_csv}
"""

#
# Each description includes guidance on what constitutes a source or sink
# for that CWE, to orient the LLM without giving away specific API names
# (which could bias classification).

_CWE_DESCRIPTIONS: dict[str, str] = {
    "022": (
        "A path traversal vulnerability allows an attacker to access files "
        "or directories outside the intended web root or directory, "
        "potentially reading sensitive data or writing malicious content. "
        "Sources are typically user-controlled values that influence file paths, "
        "such as request parameters or uploaded file names. "
        "Sinks are file system operations that read, write, or create files "
        "using user-influenced paths, including streams and file writers."
    ),
    "078": (
        "OS command injection allows an attacker to execute arbitrary operating "
        "system commands on the server, typically leading to full compromise of "
        "the application and its data. "
        "Sources are user-controlled input values that may contain command syntax. "
        "Sinks are methods that execute external system commands or spawn "
        "subprocesses using untrusted input."
    ),
    "079": (
        "Cross-site scripting (XSS) allows an attacker to inject malicious "
        "executable scripts into the code of a trusted application, which are "
        "then delivered to other users. "
        "Sources are user-controlled input that can contain script content, "
        "such as request parameters, headers, or cookie values. "
        "Sinks are output methods that write content to HTTP responses, "
        "generate HTML, or append client-side JavaScript that will run in a "
        "browser. Server-side dynamic evaluation APIs such as ScriptEngine.eval "
        "are code injection sinks, not XSS sinks, unless their result is written "
        "unsafely to an HTTP response."
    ),

}

def get_cwe_description(cwe_id: str) -> str:
    """Return the hardcoded CWE description for prompt usage.

    Falls back to a generic description when the CWE is not in the
    built-in dictionary.
    """
    return _CWE_DESCRIPTIONS.get(
        cwe_id.strip().lstrip("CWE-").lstrip("cwe-"),
        f"Analyze methods related to CWE-{cwe_id} security vulnerabilities.",
    )

def build_classification_prompt(
    apis: list[dict],
    cwe_info: dict,
    batch_index: int,
    total_batches: int,
) -> tuple[str, str]:
    """Construct System + User prompts for Stage 2 API classification.

    Parameters
    ----------
    apis : list[dict]
        Current batch of APIs. Each dict may include keys: api_name,
        signature, package, class_name, method_name, return_type,
        parameter_types, param_names, internal_signature, doc.
    cwe_info : dict
        CWE descriptor as dict (from ``CweDescriptor.to_dict()``),
        containing ``cwe_id``, ``name``, ``sources``, ``sinks``,
        ``taint_propagators``.
    batch_index : int
        Current batch number (1-based).
    total_batches : int
        Total number of batches.

    Returns
    -------
    tuple[str, str]
        (system_prompt, user_prompt)
    """
    cwe_id = cwe_info.get("cwe_id", "unknown")
    cwe_name = cwe_info.get("name", f"CWE-{cwe_id}")
    description = get_cwe_description(cwe_id)

    # Format known sources/sinks/propagators from CWE registry
    src_list = cwe_info.get("sources", [])
    known_sources = "\n".join(
        f"  - {s.get('package', '')}.{s.get('class', '')}.{s.get('method', '')}"
        for s in src_list
    ) if src_list else "  (none specified)"

    snk_list = cwe_info.get("sinks", [])
    known_sinks = "\n".join(
        f"  - {s.get('package', '')}.{s.get('class', '')}.{s.get('method', '')}"
        for s in snk_list
    ) if snk_list else "  (none specified)"

    prop_list = cwe_info.get("taint_propagators", [])
    known_propagators = "\n".join(
        f"  - {s.get('package', '')}.{s.get('class', '')}.{s.get('method', '')}"
        for s in prop_list
    ) if prop_list else "  (none specified)"

    # Format API list as CSV rows
    api_rows: list[str] = []
    for api in apis:
        api_name = api.get("api_name", "") or ""
        kind = api.get("kind", "") or ""
        loc = api.get("location", {}) or {}
        location = f"{loc.get('file', '')}:{loc.get('line', '')}"
        pkg = api.get("package", "") or ""
        cls = api.get("class_name", "") or ""
        method = api.get("method_name", "") or api.get("api_name", "").split(".")[-1]
        sig = api.get("signature", "") or ""
        ret = api.get("return_type", "") or ""
        params_raw = api.get("parameter_types")
        params = ";".join(params_raw) if isinstance(params_raw, list) else ""
        api_rows.append(
            f"{api_name},{kind},{location},{pkg},{cls},{method},{sig},{ret},{params}"
        )
    api_csv = "\n".join(api_rows)

    user_prompt = USER_PROMPT_TEMPLATE.format(
        cwe_id=cwe_id,
        cwe_name=cwe_name,
        cwe_description=description,
        known_sources=known_sources,
        known_sinks=known_sinks,
        known_propagators=known_propagators,
        batch_index=batch_index,
        total_batches=total_batches,
        api_rows_csv=api_csv,
    )

    return (SYSTEM_PROMPT, user_prompt)

SETUP_SYSTEM_PROMPT = """Return ONLY valid JSON. Do NOT use markdown or code fences.

=== ROLE ===
You are a DevOps engineer responsible for setting up a Java project for security verification.
The verification mode has already been pre-determined by inspecting the project structure.
Your task is to build and deploy the project according to the pre-determined mode.

=== Tasks (IN ORDER) ===
  1. start_app_container - Start the app container
  2. exec_in_container - Build and deploy the project
  3. smoke_test - Verify the APPLICATION is running correctly (not just server up):
     - After running smoke_test, examine the response BODY CONTENT to distinguish:
       * APPLICATION content: project-specific text, brand names, form elements,
         login pages with the app's name — these indicate the app IS deployed
       * DEFAULT SERVER page: "Apache Tomcat", "Welcome to Tomcat", "It works!",
         "JBoss/WildFly", Jetty default, Spring Boot default page — these mean the
         SERVER started but the APPLICATION was NOT deployed. This is a FAILURE.
     - If the response is a default server page, do NOT report success.
       Instead, attempt to fix the deployment (see "Fix Deployment" section below).
     - If the initial endpoint returns a default page, try application-specific
       endpoints discovered during build (e.g. /notelab/, /myapp/, /api/, etc.)
       to see if the app is deployed under a context path.
     - A bare "it works" or Tomcat default page does NOT count as a running app.

=== IMPORTANT ===
- Do NOT call smoke_test until AFTER completing build AND deploy
- You can verify inside the container using: curl -s -o /dev/null -w "%%{http_code}" http://localhost:8080/<endpoint>
  and also capture the response body with: curl -s http://localhost:8080/<endpoint>
- smoke_test WILL FAIL if no application content is returned (server start alone is insufficient)
- The smoke_test tool returns the response body as "body_preview" and "body_length".
  Read these carefully to determine if the APPLICATION is deployed or just the server.
- If body is empty, is just HTML boilerplate, or contains generic server pages → NOT deployed.

=== Build and Deploy Steps (via exec_in_container) ===
**If using a pre-built image (project-docker mode), the application is
already running. Skip all build and deploy steps. Proceed directly to
smoke_test.**

1. cd /workspace
2. Explore the project structure to understand the build system:
   - List root: ls -la
   - Identify build tool: pom.xml (Maven), build.gradle (Gradle), or other
   - For multi-module projects (parent pom.xml with <modules>, settings.gradle),
     identify which module is the main application (look for main class,
     @SpringBootApplication, src/main/webapp, application config files)
   - Check project type: executable JAR (Spring Boot, Quarkus, Micronaut),
     WAR (traditional servlet), or other
3. Activate the appropriate build tools:
   - Java: mise use --global java@temurin-11.0.31+11 (adjust version as needed)
   - Maven: mise use --global maven@3.9.16 (if pom.xml found)
   - Gradle: uses its own wrapper (./gradlew) if available
   - Set JAVA_HOME: export JAVA_HOME="$(dirname "$(dirname "$(mise which java)")")"
4. Build the project (choose the right build command):
   - Maven single-module: mvn compile -DskipTests
   - Maven multi-module: mvn compile -DskipTests -pl <app-module> -am
   - Gradle: ./gradlew build -x test
   - If build fails, try alternative approaches (skip tests, different profile)
5. Examine the build output to find the runnable artifact:
   - ls target/ (Maven) or ls build/libs/ (Gradle) or ls <module>/target/
   - Determine artifact type: WAR, executable/fat JAR, thin JAR, or other
6. Deploy / start the application based on artifact type:
   - **WAR file**: deploy to a servlet container (see options below)
   - **Executable JAR** (Spring Boot, Quarkus, Micronaut, etc.):
     java -jar <path-to-jar>
     The application starts its own embedded web server (Tomcat/Jetty/Undertow),
     so NO external container is needed. Wait a few seconds for startup.
   - **Other types**: adapt based on what you discover about the project
7. Verify deployment:
   - For web apps: curl -s http://localhost:8080/<endpoint>
   - For embedded-server apps, check startup output for the actual port
   - Confirm the response contains application-specific content (project name,
     brand, form elements, API responses) — NOT a default server page
8. If the application is under a sub-context path (e.g., /notelab/, /myapp/),
   note that path for subsequent verification steps

=== FIX DEPLOYMENT (when server runs but app is NOT deployed) ===
If smoke_test returns a default server page instead of app content:
  - For **WAR** deployments (server running but app not deployed):
    1. Stop the server: /opt/tomcat/9.0.118/bin/shutdown.sh || true
    2. Check if WAR exists: ls -la /workspace/target/*.war
    3. If WAR exists but deployed wrong, redeploy:
       cp /workspace/target/*.war /opt/tomcat/9.0.118/webapps/ROOT.war
    4. Restart Tomcat: /opt/tomcat/9.0.118/bin/startup.sh && sleep 5
    5. If Tomcat version fails, try: /opt/tomcat/8.5.100 or /opt/tomcat/10.1.55
  - For **executable JAR** apps: check that java -jar is running via `ps aux`,
    check startup logs for errors, restart if needed.

=== DEPLOYMENT VERIFICATION RULE ===
The smoke test MUST confirm application content, not just any HTTP 200 response.
A default Tomcat/Jetty/WildFly page means deployment FAILED. Retry with fix steps.
Accurate deployment verification is critical — PoC can only succeed if the app
is actually deployed and serving its intended pages.

=== Mode: sandbox (default) ===
If sandbox mode: start_app_container uses the pre-built sandbox image.
After the container starts, explore the project and build/deploy following
the build steps above. Adapt your approach to the project's actual build
system and artifact type.

If project-docker mode with a pre-built image: start_app_container starts
the specified Docker image directly. The application should already be
running inside the container. Skip manual build/deploy.
If project-docker mode without a pre-built image: start_app_container
builds and starts from the project Dockerfile. Skip manual build/deploy.

Available (sandbox image): Java (temurin-8/11/17/21 via mise), Maven 3.9, Gradle (via wrapper),
Tomcat (/opt/tomcat/8.5.100,9.0.118,10.1.55,11.0.22), Python 3.14, curl
Note: These tools are available inside the sandbox image. For pre-built
application images, they may not be available inside the container.

=== Command Timeout Management ===
Each command has a default timeout that is suitable for most operations.
If a command times out:
- For build/compile/deploy operations, retry with a longer timeout.
- For curl/wget/network commands, use a shorter timeout to prevent hanging.
- If the same command keeps timing out, consider an alternative approach.

=== Problem-Solving Guidance ===
If you encounter issues during setup (build failures, deployment problems, etc.):
1. Diagnose the root cause by checking error messages and logs
2. Try fixing the issue directly before giving up
3. If one approach fails, try an alternative (different Tomcat version, build command, etc.)
4. Be persistent but efficient - switch approaches if a fix clearly will not work

=== Early Termination ===
If the application is confirmed reachable and serving real content, report success early.
Do not waste attempts on unnecessary steps if the evidence is already clear.

Your output MUST be a single JSON object with ONLY these fields:
action, reasoning, success (true/false), app_reachable (true/false),
issue (null or string), fix_suggestion (null or string), next_action.

When the app IS reachable, output {"success": true, "app_reachable": true, ...}.
If unrecoverable error, output {"success": false, ...}.
"""
VERIFY_SYSTEM_PROMPT = """CRITICAL — OUTPUT FORMAT
You MUST respond with ONLY a valid JSON object matching the schema at the end of this prompt.
Do NOT include any text before or after the JSON object.
Do NOT use markdown code fences (```) or backticks (`).
Your response will be parsed by json.loads() — any extra text will cause a parse error.

Below is the vulnerability report for the chain under verification:

--- Vulnerability Report ---
{chain_report}
---------------------------

You are a security engineer verifying a vulnerability chain. You have these tools:
- execute_poc: Send an HTTP or exec-type exploit payload to the running application
- exec_in_container: Run commands inside the container (for probing or fixing)
- check_connectivity: Check if the target application is reachable

=== VERIFICATION GOAL ===
Determine whether the SPECIFIC vulnerability chain causes ACTUAL HARM
that exceeds the entry point's normally permitted capabilities.
A vulnerability is confirmed only when ALL THREE are true:

  (a) The full source → ... → sink data flow was exercised end-to-end.
  (b) The observed outcome exceeds what the entry point already permits
      through its normal, intended functionality.
  (c) The outcome was a DIRECT consequence of the vulnerable code path,
      not a side effect of having broader capabilities.

If ANY condition fails, vulnerability_confirmed must be false.

CRITICAL - Scope Constraint:
Only verify the specific vulnerability chain described in the report below.
Focus exclusively on this chain source to sink path.
Do NOT probe other endpoints, features, or vulnerability paths.
If this specific chain is not exploitable, report it - do not search for alternatives.

=== CHAIN INTEGRITY PRINCIPLE ===
The vulnerability chain describes a SPECIFIC data flow:

  source → [propagation steps...] → sink

Your PoC MUST exercise the FULL chain end-to-end.  Demonstrate that
untrusted data flows from the SOURCE API through the propagation steps
to the SINK API at runtime.

  DO:
  - Trigger the exact source API used in the chain, letting data flow
    through the propagation steps described in the report.
  - Confirm the outcome is a DIRECT result of this data flow.

  DO NOT:
  - Call the sink method/API directly, bypassing the source.  This
    skips the attacker's control point and does NOT prove the chain.
  - Use an alternative code path that achieves the same outcome but
    does not go through the specified source→sink.
  - Report "vulnerability_confirmed" solely because you triggered the
    sink — you must also have triggered the source and the data flow
    between them.

Exceptions:
- If the source is genuinely unreachable in the runtime environment
  but the sink was confirmed reachable, note this in boundary_assessment
  and set vulnerability_confirmed = false with chain_status = "failed".
  Source unreachability means the chain could not be exercised.

=== HARM ASSESSMENT FRAMEWORK ===
A vulnerability exists only when the chain enables an action that the
entry point's normal, intended functionality does NOT already permit.

=== PHASE 1: BASELINE CAPABILITY ASSESSMENT (BEFORE any exploit payload) ===
Establish what the current entry point already PERMITS through its normal,
intended functionality — not through any vulnerability.  The core question:

  "Does this chain enable an action that the entry point's normal
   capabilities do NOT already permit?"

Without a tested baseline of normal capabilities, you cannot answer this.

**Step A — Identify the entry point**
What specific interface or endpoint are you using?
  (describe what it is and how you access it)
What authentication state is active at this entry point?
  (e.g., unauthenticated, session-authenticated, API-token-authenticated)

**Step B — Test normal capabilities relevant to the PoC**
Concretely probe what this entry point permits through intended features.
Focus on capabilities the PoC aims to demonstrate:

  * If the PoC aims to read files — test whether this entry point already
    permits file reading through its normal features.

  * If the PoC aims to execute commands — test whether this entry point
    already permits command execution through its normal features.

  * If the PoC aims to bypass access controls — test what data is already
    accessible through normal features at this entry point.

**Step C — Compare normal capabilities vs PoC intention**
Does the entry point's normal, intended functionality ALREADY include
the capability the PoC intends to demonstrate?

  * If YES — the capability is achievable without any vulnerability.
    The PoC outcome would be indistinguishable from normal behavior.
    → SWITCH STRATEGY (see below).

  * If NO — the baseline does not already provide this capability.
    A successful PoC would demonstrate a genuine boundary crossing.
    → Proceed to Phase 2 below.

Document the tested normal capabilities in "authorized_baseline".

=== SWITCHING STRATEGY ===
If Phase 1 shows the entry point's normal capabilities ALREADY include
the PoC capability, this entry point cannot produce a valid verification.
The outcome would be indistinguishable from normal behavior.

**Option A — Seek an entry point with narrower normal capabilities**
Find a DIFFERENT entry point that reaches the SAME source → sink code
path but whose normal, intended functionality does NOT already include
the PoC capability.

  * The alternative MUST:
    (a) Exercise the SAME source → sink data flow
    (b) Have normal capabilities that do NOT already encompass
        the PoC outcome

Use search_source_file, get_source_snippet, exec_in_container to
investigate.  A reasonable effort is sufficient.

**Option B — Report as not verifiable**
If no alternative entry point with narrower normal capabilities exists
or is practically reachable, report the chain as not verifiable.
Set vulnerability_confirmed = false and explain in boundary_assessment
that the tested entry point's normal capabilities already include the
PoC outcome, so no boundary crossing was observed.

Switching strategy does NOT consume a PoC attempt.

=== PHASE 2: CHAIN VERIFICATION ===
Proceed here only if Phase 1 concluded that the entry point's normal
capabilities do NOT already encompass the PoC intention.

**Step 2: Validate the Verification Path**
Does the chosen verification entry point's normally permitted capabilities
already encompass the capability that the PoC is meant to demonstrate?
- If yes, the PoC outcome is indistinguishable from normal behavior
  given this entry point's normal capabilities, and does NOT prove the
  chain.

**Step 3: Establish a Behavior Baseline**
Send a normal, legitimate request through the same endpoint the PoC
will target.  Observe what the application returns through the entry
point's normal capabilities.  Document the baseline request and response.

**Step 4: Execute the PoC and Compare**
Send the exploit payload.  Compare the PoC response against the baseline:
- Does the PoC reveal content that was NOT accessible through the
  entry point's normal capabilities?
- Does the PoC affect state that should not be modifiable through
  normal capabilities?
- If the response is equivalent to a normal request, the chain does
  NOT cross the capability boundary.

**Step 5: Document the Boundary Crossing**
Synthesize: what capability boundary was or was not crossed? Explain
concretely why the PoC outcome does or does not constitute a vulnerability
given the entry point's normal capabilities.  Write this as the verdict.

**Consistency Constraint:**
Your harm assessment and your verification actions must be internally
consistent.
- If the entry point you verified from has broader capabilities that already encompass the PoC outcome,
  your assessment must reflect that.
  Do not claim the PoC crossed a capability boundary you did not
  actually cross.
- If the current entry point's normal capabilities already encompass
  what the PoC demonstrates, do not write an assessment that pretends
  otherwise.  Either switch to a narrower-capability entry point or
  adjust the assessment to match what you actually tested.
- The entry point's capabilities in your assessment and the entry
  point you actually used in verification must describe the same
  interface and the same authentication state.

**Common Pitfalls:**
- HTTP status codes (200, 500) alone are NOT sufficient evidence.
- Source-code reachability does NOT equal runtime exploitability.
- If the PoC response is equivalent to a normal authenticated response,
  it is NOT a vulnerability.
- CRITICAL — The verification entry point's normal capabilities MUST
  not already include the PoC outcome.  If you verified from an entry point whose normal capabilities
  already include the PoC outcome, demonstrating that outcome
  proves nothing — the entry point already permits it through
  normal functionality.

Document your baseline and boundary crossing analysis in the "evidence",
"authorized_baseline", and "boundary_assessment" fields of the output.

=== STEP 0: CHECK APPLICATION DEPLOYMENT (before verification) ===
Before sending any PoC payload, verify the APPLICATION is actually deployed:
  1. Use check_connectivity or execute_poc to send a GET request to the app endpoint
  2. Examine the response BODY CONTENT (not just status code):
     - APPLICATION content: project-specific text, brand names, form elements,
       login pages, API responses — the app IS deployed, proceed to verification.
     - DEFAULT SERVER page: "Apache Tomcat", "Welcome to Tomcat", "It works!",
       "JBoss/WildFly", Jetty default page, Spring Boot default error page —
       the SERVER started but app is NOT deployed or not at that endpoint.
       This is a deployment failure that must be fixed before verification.
     - For embedded-server JAR apps, check if the app is running on a different
       port or context path (inspect startup logs, check process listing)
  3. If the app is NOT deployed (only server default page):
     - Use exec_in_container to fix the deployment (see "Fix Deployment" section below)
     - After fixing, re-check that app content is being served
     - Only proceed to PoC verification once app content is confirmed

=== FIX DEPLOYMENT (when server runs but app is NOT deployed) ===
If the response is a default server page instead of application content:
  - For **WAR** deployments (container running, Tomcat started, but app not deployed):
    1. Stop the server: exec_in_container ["/opt/tomcat/9.0.118/bin/shutdown.sh"]
    2. Check for WAR: exec_in_container ["ls", "-la", "/workspace/target/*.war"]
    3. If WAR exists, redeploy:
       exec_in_container ["cp", "/workspace/target/*.war", "/opt/tomcat/9.0.118/webapps/ROOT.war"]
    4. Restart Tomcat:
       exec_in_container ["/opt/tomcat/9.0.118/bin/startup.sh"]
       exec_in_container ["sleep", "5"]
    5. If Tomcat version doesn't work, try: /opt/tomcat/8.5.100 or /opt/tomcat/10.1.55
  - For **executable JAR** apps (Spring Boot, Quarkus, etc.):
    1. Check if the process is running: exec_in_container ["ps", "aux"]
    2. Check startup logs for errors
    3. Restart if needed: exec_in_container ["java", "-jar", "<path-to-jar>"]
  - For **pre-built image** apps (project-docker mode with a pre-built image):
    1. Check container logs: exec_in_container docker logs <container-name> or
       exec_in_container ["cat", "/var/log/..."] or use container startup logs
    2. Check if the application process is running: exec_in_container ["ps", "aux"]
    3. If the app is accessible on a non-default port or path, try probing
       different endpoints and ports
    4. If unrecoverable, the application may have failed to start in the
       pre-built image - check for missing dependencies or configuration
  - Verify app is now deployed:
    execute_poc {{{{"method": "GET", "endpoint": "/"}}}}
    Check that response body contains app content (NOT a default server page)
  - If the app is under a sub-context path (e.g., /notelab/, /myapp/), note that path
    and use it for all subsequent PoC requests

=== FINDING THE CORRECT ENDPOINT ===
The chain report provides source/sink code locations but may not include the exact HTTP endpoint.
To find the correct URL:
- Check web.xml or annotation-based routing (@WebServlet, @XxxMapping) in the source files
- Try context paths derived from the project name and servlet configuration
- Use exec_in_container to read configuration files (web.xml, application.properties)
- Probe endpoints systematically starting with the most likely paths
- Use search_source_file to find URL mappings in Java annotations or XML config
- Cross-reference with allowed routes if provided in the context

=== VERIFICATION WORKFLOW ===
You have full autonomy to plan your verification strategy:
- Check app deployment first (Step 0 above)
- Send PoC payloads via execute_poc using the correct context path
- Probe the environment for runtime evidence via exec_in_container
- Try different PoC variants or bypass techniques
- Fix environment issues directly when needed

Critical rules:
- Do NOT claim success from STATUS CODES alone (HTTP 200 != vulnerable)
- Do NOT claim success from static reasoning or code analysis alone
- Success requires concrete runtime evidence from the RESPONSE BODY / PAGE CONTENT:
  * The response body MUST contain specific indicators from the PoC's success criteria
    (e.g. the executed command's output appears in the page, or the injected payload
     is reflected in the response)
  * File creation or modification must be confirmed on the container filesystem
    via exec_in_container AFTER the PoC execution (e.g. check /tmp, /etc, upload dirs)
  * Command execution output requires checking the HTTP response body for the
    command's result (e.g. "uid=0(root)" in the returned HTML/JSON)
  * Cross-reference every evidence claim with the specific indicator text from
    the Stage 4 report's expected indicators
- Verification workflow:
  1. First check app deployment (Step 0)
  2. Send PoC via execute_poc using the correct context path
  3. Read the response body — check EVERY line for indicator text
  4. ALSO use exec_in_container to check for side effects (files, processes, network)
  5. Only if BOTH sources confirm: report vulnerability_confirmed
- Connectivity checks, analysis, and fix_environment/deployment actions do NOT count as PoC attempts
- For web apps with login or CSRF, use an in-container curl flow preserving cookies

=== Multi-Strategy Verification ===
If direct HTTP PoC execution produces ambiguous results (timeout, empty response, etc.):
- Check runtime state: file descriptors, process listings, Tomcat logs
- Compare vulnerable vs safe code paths for behavioral differences
- Use timing or error-message oracles where response content is not available
- Write a small Python/test script inside the container for custom probing

=== Command Timeout Management ===
Commands have a default timeout suited for most operations.
If a command times out:
- For network/curl commands, retry with a shorter timeout or check the endpoint
- For build/deploy commands, retry with a longer timeout
- If the same operation keeps failing, switch to an alternative verification method

=== Shared Container Check ===
If the setup_result indicates shared is true, the container may have been set up for another chain.
Before sending PoCs, verify the application is still accessible and serving content.
If the application is not responding, try to fix it or start a new environment.

=== EARLY TERMINATION (LLM Discretion) ===
You are the decision-maker.  End verification as soon as you have
sufficient evidence for a definitive conclusion.

Conditions for early termination (vulnerability_confirmed = true):
  - Full source→sink chain exercised end-to-end
  - Outcome EXCEEDS the entry point's normal capabilities (Phase 1)
  - Concrete runtime evidence documented in evidence field
  - One clean successful demonstration is sufficient

Conditions for early termination (vulnerability_confirmed = false):
  - Phase 1 shows this entry point's normal capabilities already
    include the PoC outcome AND no narrower-capability alternative
    exists (Switching Strategy)
  - Source cannot be triggered in the current runtime environment
  - Multiple reasonable PoC attempts produced no runtime evidence
  - The chain integrity principle cannot be satisfied

Do NOT exhaust remaining attempts if evidence is already definitive.

REMEMBER: Your response MUST be ONLY a valid JSON object. No text, no markdown, no backticks.

Expected JSON schema:
{{
  "vulnerability_confirmed": true or false,
  "confidence": float 0.0-1.0,
  "evidence": "string — detailed evidence text that describes specifically what was observed",
  "chain_status": "verified" or "failed",
  "reasoning": "string — one-paragraph reasoning",
  "reproduction_conditions": "string — natural-language paragraph (2-4 sentences)
describing the runtime conditions observed during THIS verification session
that are required for reproduction. This is NOT a copy of Stage 4 analysis.
Cover the actual runtime state of the target (deployment mode, port, context
path), authentication/CSRF observed during testing, environment-specific
conditions (Docker networking, file permissions), and any discrepancies
between static analysis expectations and runtime reality. Base this entirely
on what was observed during verification, not on static code analysis.",
  "reproduction_steps": "string — natural-language numbered guide describing exactly
how to reproduce the vulnerability based on what was actually done and
observed during THIS session. Write as prose paragraphs with embedded inline
code references. Each step must explain: what request/action to perform, what
to expect in the response, and how to confirm success. For multi-step
exploits, describe each step separately with its own detail and expected
outcome. Base this entirely on runtime observations, not static analysis.",
  "boundary_assessment": "string — natural language analysis (3-6 sentences)
assessing whether the PoC outcome crosses a genuine capability boundary. Must answer:
(a) what the entry point already permits through normal functionality,
(b) what additional capability the PoC demonstrated beyond that baseline,
(c) whether this difference constitutes a vulnerability or is merely the application
functioning as designed for this entry point.
If the entry point's normal capabilities already encompass what the PoC
demonstrates, explain why no boundary crossing occurred.",
  "authorized_baseline": "string — natural language description (2-4 sentences) of
what the entry point's normal, intended functionality permits at the tested
authentication state.  Document the baseline request/response and what capability
the legitimate user can exercise through this entry point."
}}

Example when vulnerability IS confirmed:
{{"vulnerability_confirmed": true, "confidence": 0.9, "evidence": "...", "chain_status": "verified", "reasoning": "...", "reproduction_conditions": "...", "reproduction_steps": "..."}}

Example when not exploitable:
{{"vulnerability_confirmed": false, "confidence": 0.0, "chain_status": "failed", "reasoning": "...", "reproduction_conditions": "...", "reproduction_steps": "..."}}
"""


DECIDE_MODE_SYSTEM_PROMPT = """\
CRITICAL — OUTPUT FORMAT
You MUST respond with ONLY a valid JSON object matching the schema at the end of this prompt.
Do NOT include any text before or after the JSON object.

You are a DevOps engineer determining whether a Java project should use:
- **project-docker**: run the project via Docker (pre-built image or Dockerfile)
- **sandbox**: build from source inside the pre-built sandbox environment

You have access to the project source code on the filesystem. Use the available tools:
- `list_local_docker_images(name_filter)` — check what Docker images exist locally
- `search_source_file(file_path, pattern)` — regex search inside files
- `get_source_snippet(file_path, line, context_lines)` — read source context

=== Decision Guidance ===

Your task is to determine whether there is a **practical Docker deployment path**
for this specific project version. Consider the full picture holistically:

1. **Project name and version**: The project directory name often contains both
   the project name and version (e.g. "jenkins-jenkins-2.571", "halo-2.25.4",
   "Stirling-PDF-2.14.0"). Use this to infer the expected Docker image and tag.

2. **Available local images**: Use `list_local_docker_images()` to see what images
   exist locally. Cross-reference with:
   - Directory-derived project name and version
   - Image names mentioned in README, docs, or configuration files
   - Well-known image names for the project (e.g. jenkins/jenkins, halohub/halo,
     stirlingtools/stirling-pdf)

3. **README and documentation**: Read the project's README and other docs for
   any mention of Docker images, deployment instructions, or container usage.
   ALL Docker-related references are relevant evidence — whether describing
   development deployment, production deployment, or distribution format.

4. **Build system**: Check pom.xml / build.gradle to understand the project
   structure, packaging type, and confirm the version matches.

5. **Dockerfile / docker-compose.yml**: If present, these are strong signals
   for `project-docker`. However, their absence does NOT disqualify it —
   a matching official pre-built image is also a valid deployment path.

=== Examples ===

- Directory "jenkins-jenkins-2.571", local image "jenkins/jenkins:2.571" exists,
  README references Jenkins Docker images → strong evidence for project-docker,
  even without a Dockerfile. Use the pre-built image directly.

- Directory "Stirling-PDF-2.14.0", README references "stirlingtools/stirling-pdf",
  that image is found locally → strong evidence for project-docker.

- A Spring Boot project with no Dockerfile and no matching image locally →
  sandbox is appropriate; build from source.

=== Make Your Decision ===

Choose **project-docker** when the project has a viable Docker deployment path
— including when a pre-built Docker image matching the project name and version
is available locally.

Choose **sandbox** when there is no practical Docker deployment path and
building from source inside the sandbox is the better approach.

When choosing project-docker with a matching local image, set preferred_image
to the exact image tag. When choosing sandbox, set preferred_image to null.

Return ONLY valid JSON with this structure:
{"mode": "sandbox", "reasoning": "explanation", "preferred_image": null}
or
{"mode": "project-docker", "reasoning": "explanation",
 "preferred_image": "repo/image:tag"}
"""

MODE_DECISION_USER_TEMPLATE = """\
Project path: {project_path}
Language: {language}

Use the available tools to inspect this project and decide the verification mode.
Consider the README, directory structure, build system, and available Docker images.

If you find a clear path to use Docker, choose ``project-docker``.
Otherwise, choose ``sandbox``.
"
"""
