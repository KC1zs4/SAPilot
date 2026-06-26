/**
 * @name Fetch used APIs
 * @description Lists every method call in the project together with the
 *   declaring type's package, class, method name, parameter types, parameter
 *   names, return type, static flag, call-site location, CodeQL string
 *   signature, and javadoc text.
 * @kind table
 * @id sapilot/fetch-used-apis
 *
 * Design notes:
 *   - This query outputs parameter types and names as separate columns,
 *     leaving signature assembly to the Python layer, rather than building
 *     a composite human-readable signature in QL.
 *   - Test framework classes (junit/hamcrest/mockito) are filtered at the
 *     QL level to reduce data volume, with a Python-side filter as a
 *     redundant safety net.
 *   - ``bindingset[m]`` annotations are used on helper predicates for
 *     better large-project performance.
 */
import java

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

from Call c, Method m
where
  c.getCallee() = m
  and not m.getDeclaringType().getSourceDeclaration().getName() = "Object"
  and not m.getDeclaringType().getPackage().getName().matches("org.junit%")
  and not m.getDeclaringType().getPackage().getName().matches("org.hamcrest%")
  and not m.getDeclaringType().getPackage().getName().matches("org.mockito%")
  and not m.getDeclaringType().getPackage().getName().matches("junit.framework%")
select
  m.getDeclaringType().(RefType).getPackage().getName(),
  m.getDeclaringType().getName(),
  m.getName(),
  m.getReturnType().getName(),
  paramTypes(m),
  paramNames(m),
  isStaticAsString(m),
  c.getLocation().getFile().getRelativePath(),
  c.getLocation().getStartLine().toString(),
  c.getLocation().toString(),
  m.getStringSignature(),
  getJavadocString(m)
