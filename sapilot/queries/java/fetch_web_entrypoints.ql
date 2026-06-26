/**
 * @name Fetch Java web entrypoints
 * @description Lists framework-managed request parameters and response return
 *   values that are not ordinary method calls, but are important source/sink
 *   candidates for Java web applications.
 * @kind table
 * @id sapilot/fetch-web-entrypoints
 */
import java
import semmle.code.java.frameworks.spring.SpringController

bindingset[m]
string paramTypes(Callable m) {
  result = concat(int i | i = [0 .. m.getNumberOfParameters() - 1]
                  | m.getParameter(i).getType().getName(),
                  ";" order by i asc)
}

bindingset[m]
string paramNames(Callable m) {
  result = concat(int i | i = [0 .. m.getNumberOfParameters() - 1]
                  | m.getParameter(i).getName(),
                  ";" order by i asc)
}

string isStaticAsString(Callable m) {
  if m.isStatic() then result = "true" else result = "false"
}

bindingset[m]
string getJavadocString(Callable m) {
  exists(Javadoc d | m.getDoc().getJavadoc() = d) and
  result = concat(int i | i = [0 .. m.getDoc().getJavadoc().getNumChild() - 1]
                  | m.getDoc().getJavadoc().getChild(i).getText(),
                  " " order by i asc)
  or
  result = ""
}

predicate isServletHandler(Method m) {
  exists(RefType servlet |
    servlet.hasQualifiedName("javax.servlet.http", "HttpServlet") and
    m.getDeclaringType().getASupertype*() = servlet
  ) and
  (
    m.getName() = "doGet" or
    m.getName() = "doPost" or
    m.getName() = "doPut" or
    m.getName() = "doDelete" or
    m.getName() = "doPatch" or
    m.getName() = "doHead" or
    m.getName() = "doOptions" or
    m.getName() = "service"
  )
}

predicate isServletRequestType(Type t) {
  exists(RefType request |
    request.hasQualifiedName("javax.servlet", "ServletRequest") and
    t.(RefType).getASupertype*() = request
  )
  or
  exists(RefType request |
    request.hasQualifiedName("javax.servlet.http", "HttpServletRequest") and
    t.(RefType).getASupertype*() = request
  )
}

string getFramework(Method m) {
  isServletHandler(m) and result = "servlet"
  or
  not isServletHandler(m) and result = "spring-mvc"
}

from
  Method m, string kind, string paramIndex,
  string paramName, string paramType, string file, string line, string locationString
where
  exists(SpringRequestMappingMethod sm, SpringRequestMappingParameter p, int i |
    sm = m and
    p.isTaintedInput() and
    p = sm.getParameter(i) and
    kind = "web_entry_param" and
    paramIndex = i.toString() and
    paramName = p.getName() and
    paramType = p.getType().getName() and
    file = p.getLocation().getFile().getRelativePath() and
    line = p.getLocation().getStartLine().toString() and
    locationString = p.getLocation().toString()
  )
  or
  exists(ReturnStmt ret |
    exists(SpringRequestMappingMethod sm |
      sm = m and
      sm.isResponseBody()
    ) and
    ret.getEnclosingCallable() = m and
    exists(ret.getExpr()) and
    kind = "web_response_return" and
    paramIndex = "" and
    paramName = "" and
    paramType = "" and
    file = ret.getLocation().getFile().getRelativePath() and
    line = ret.getLocation().getStartLine().toString() and
    locationString = ret.getLocation().toString()
  )
  or
  exists(Parameter p, int i |
    isServletHandler(m) and
    m.getParameter(i) = p and
    isServletRequestType(p.getType()) and
    kind = "web_entry_param" and
    paramIndex = i.toString() and
    paramName = p.getName() and
    paramType = p.getType().getName() and
    file = p.getLocation().getFile().getRelativePath() and
    line = p.getLocation().getStartLine().toString() and
    locationString = p.getLocation().toString()
  )
select
  kind,
  getFramework(m),
  m.getDeclaringType().(RefType).getPackage().getName(),
  m.getDeclaringType().getName(),
  m.getName(),
  m.getReturnType().getName(),
  paramTypes(m),
  paramNames(m),
  isStaticAsString(m),
  paramIndex,
  paramName,
  paramType,
  file,
  line,
  locationString,
  m.getStringSignature(),
  getJavadocString(m)
