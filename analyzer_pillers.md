# Analyzer Pillers
## 1. Code Quality Analytics
### Metrics:
- Lines of code (LOC)
- Number of files/modules
- Function count
- Average function length
- Cyclomatic complexity
- Nesting depth
- Duplicate code percentage
- Dead code detection
- Code smell detection
- Maintainability index

### Questions answered:
- Which modules are difficult to maintain?
- Which files are becoming too complex?

### Tools:
- ESLint
- SonarQube
- Tree-sitter
- AST parsing

## 2. Time Complexity Analytics
### Metrics:
- Time Complexity (TC)
- Big O notation
-Worst-case performance
- Best-case performance
- Average-case performance
- Space complexity
- Recursion analysis
- Loop analysis
- Inefficiency detection
- Algorithm analysis

### Questions answered:
- Which functions are too slow?
- Which parts of the code need optimization?
- How does the code scale with more input?

### Tools:
- Treemod, Treemod+, Tree-sitter
- AST parsing
- Pattern matching
- Graph algorithms

## 3. Dependency Analytics

Analyze libraries and package relationships.

### Metrics:

- Dependency graph
- Most-used packages
- Outdated libraries
- Vulnerable dependencies
- Unused packages
- Dependency depth

### Questions:

Which package introduces risk?
Which dependency causes bloat?

## 4. Security Analytics

Very useful.

### Detect:

- API keys
- Tokens
- Hardcoded passwords
- SQL injection patterns
- unsafe eval()
- vulnerable dependencies
- suspicious shell execution

### Metrics:

- vulnerability count
- severity score
- attack surface estimation