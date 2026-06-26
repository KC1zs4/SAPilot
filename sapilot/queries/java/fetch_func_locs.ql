import java

from
  /* Callable includes both Method and Constructor.
     Using Callable instead of Method ensures constructors are captured. */
  Callable c
where
  c.fromSource() and
  c.getName() != ""
select
  c.getName() as name,
  c.getFile().getRelativePath() as file,
  c.getLocation().getStartLine() as start_line,
  c.getLocation().getEndLine() + c.getTotalNumberOfLines() as end_line
