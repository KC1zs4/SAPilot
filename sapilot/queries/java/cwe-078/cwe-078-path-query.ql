/**
 * @name CWE-078: OS Command Injection
 * @description Allowing user input to flow into OS command execution
 *              enables arbitrary command injection.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision high
 * @id sapilot/cwe-078-path-query
 * @tags security
 *       external/cwe/cwe-078
 */
import java
import MyCwe078Query
import MyCwe078Flow::PathGraph

from MyCwe078Flow::PathNode source, MyCwe078Flow::PathNode sink
where MyCwe078Flow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "OS command injection: $@ flows to $@",
  source.getNode(), "user input", sink.getNode(), "command execution"
