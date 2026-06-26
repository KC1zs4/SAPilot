/**
 * @name CWE-079: Cross-Site Scripting (XSS)
 * @description Writing user input directly to a web page
 *              allows for a cross-site scripting vulnerability.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 6.1
 * @precision high
 * @id sapilot/cwe-079-path-query
 * @tags security
 *       external/cwe/cwe-079
 */
import java
import MyCwe079Query
import MyCwe079Flow::PathGraph

from MyCwe079Flow::PathNode source, MyCwe079Flow::PathNode sink
where MyCwe079Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Cross-site scripting vulnerability: $@ flows to $@",
  source.getNode(), "user input", sink.getNode(), "HTTP response output"
