/**
 * Provides dataflow configuration for CWE-079 cross-site scripting detection.
 */
import java
import semmle.code.java.dataflow.TaintTracking
private import semmle.code.java.dataflow.ExternalFlow
import MySources
import MySinks
import MySummaries

module MyCwe079Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node src) { isLLMSource(src) }

  predicate isSink(DataFlow::Node snk) { isLLMSink(snk) }

  predicate isAdditionalFlowStep(DataFlow::Node n1, DataFlow::Node n2) {
    isLLMStep(n1, n2)
  }
}

module MyCwe079Flow = TaintTracking::Global<MyCwe079Config>;
