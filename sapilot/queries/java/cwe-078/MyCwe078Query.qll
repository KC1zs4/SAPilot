/**
 * Provides dataflow configuration for CWE-078 OS command injection detection.
 */
import java
import semmle.code.java.dataflow.TaintTracking
private import semmle.code.java.dataflow.ExternalFlow
import MySources
import MySinks
import MySummaries

module MyCwe078Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node src) { isLLMSource(src) }

  predicate isSink(DataFlow::Node snk) { isLLMSink(snk) }

  predicate isAdditionalFlowStep(DataFlow::Node n1, DataFlow::Node n2) {
    isLLMStep(n1, n2)
  }
}

module MyCwe078Flow = TaintTracking::Global<MyCwe078Config>;
