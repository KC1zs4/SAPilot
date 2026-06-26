/**
 * @name CWE-022: Path Traversal
 * @description Accessing paths influenced by users can allow an attacker
 *              to access unexpected resources.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id sapilot/cwe-022-path-query
 * @tags security
 *       external/cwe/cwe-022
 */
import java
import MyCwe022Query
import MyCwe022Flow::PathGraph

from MyCwe022Flow::PathNode source, MyCwe022Flow::PathNode sink
where MyCwe022Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Path traversal vulnerability: $@ flows to $@",
  source.getNode(), "user input", sink.getNode(), "file operation"
