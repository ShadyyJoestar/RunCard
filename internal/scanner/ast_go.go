package scanner

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

var (
	reSQLKeyword = regexp.MustCompile(`(?i)\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b`)
	goASTRuleIDs = []string{"SEC-GO-001", "SEC-GO-002", "SEC-GO-003", "SEC-GO-004", "SEC-GO-005"}
)

type astResult struct {
	findings       []model.Finding
	scannedPaths   []string
	skippedPaths   []string
	ignoredMatches int
}

func scanGoASTDir(
	absRoot string,
	cfg config.Config,
	ecos []model.Ecosystem,
	includeTests bool,
	disabled map[string]struct{},
) astResult {
	res := astResult{
		findings: make([]model.Finding, 0),
	}
	if allRulesDisabled(goASTRuleIDs, disabled) {
		return res
	}
	ecoFilter := buildEcosystemFilter(ecos)
	if len(ecoFilter) > 0 {
		if _, ok := ecoFilter[model.EcoGo]; !ok {
			return res
		}
	}

	ignoreSet := buildIgnoreSet(cfg.IgnorePaths)
	maxBytes := resolveMaxBytes(cfg.Scanner.MaxFileSizeKB)

	_ = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d == nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)

		if d.IsDir() {
			if relSlash != "." {
				if _, skip := ignoreSet[d.Name()]; skip {
					return filepath.SkipDir
				}
				if _, skip := ignoreSet[relSlash]; skip {
					return filepath.SkipDir
				}
			}
			return nil
		}

		if !strings.HasSuffix(strings.ToLower(relSlash), ".go") {
			return nil
		}
		if shouldSkipFile(relSlash, includeTests) {
			res.skippedPaths = append(res.skippedPaths, relSlash)
			return nil
		}
		fInfo, statErr := d.Info()
		if statErr != nil || fInfo.Size() > maxBytes {
			res.skippedPaths = append(res.skippedPaths, relSlash)
			return nil
		}

		findings, ignored, ok := scanGoASTFile(path, relSlash, disabled)
		if !ok {
			res.skippedPaths = append(res.skippedPaths, relSlash)
			return nil
		}
		res.scannedPaths = append(res.scannedPaths, relSlash)
		res.ignoredMatches += ignored
		res.findings = append(res.findings, findings...)
		return nil
	})
	return res
}

func allRulesDisabled(ids []string, disabled map[string]struct{}) bool {
	for _, id := range ids {
		if _, skip := disabled[id]; !skip {
			return false
		}
	}
	return true
}

func scanGoASTFile(absPath, relSlash string, disabled map[string]struct{}) ([]model.Finding, int, bool) {
	info, err := os.Lstat(absPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil, 0, false
	}
	src, err := os.ReadFile(absPath)
	if err != nil {
		return nil, 0, false
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, absPath, src, parser.ParseComments)
	if err != nil {
		return nil, 0, false
	}

	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	findings := make([]model.Finding, 0)
	seen := make(map[string]struct{})
	ignoredCount := 0

	addFinding := func(id string, sev model.Severity, line int, title, message, fix string) {
		if _, skip := disabled[id]; skip {
			return
		}
		key := id + ":" + itoa(line)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}

		if isLineIgnored(lines, line, id) {
			ignoredCount++
			return
		}

		status := model.StatusWarn
		if sev == model.SevCritical || sev == model.SevHigh {
			status = model.StatusFail
		}
		findings = append(findings, model.Finding{
			ID:        id,
			Category:  model.CatSecurity,
			Ecosystem: model.EcoGo,
			Severity:  sev,
			Status:    status,
			Title:     title,
			Message:   message,
			Fix:       fix,
			File:      relSlash,
			Line:      line,
			Source:    "ast",
		})
	}

	tlsAliases := make(map[string]struct{})
	execAliases := make(map[string]struct{})
	fmtAliases := make(map[string]struct{})
	httpAliases := make(map[string]struct{})
	hasDotHTTP := false

	type importHit struct {
		path string
		line int
	}
	var textTmplImports []importHit
	var weakCryptoImports []importHit

	for _, imp := range file.Imports {
		pkgPath, unqErr := strconv.Unquote(imp.Path.Value)
		if unqErr != nil {
			continue
		}
		alias := defaultPackageName(pkgPath)
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		if alias == "_" {
			continue
		}
		line := fset.Position(imp.Pos()).Line
		switch pkgPath {
		case "crypto/tls":
			tlsAliases[alias] = struct{}{}
		case "os/exec":
			execAliases[alias] = struct{}{}
		case "fmt":
			fmtAliases[alias] = struct{}{}
		case "net/http":
			if alias == "." {
				hasDotHTTP = true
			} else {
				httpAliases[alias] = struct{}{}
			}
		case "text/template":
			textTmplImports = append(textTmplImports, importHit{path: pkgPath, line: line})
		case "crypto/md5", "crypto/sha1":
			weakCryptoImports = append(weakCryptoImports, importHit{path: pkgPath, line: line})
		}
	}

	usesHTTPResponseWriter := false

	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			return false
		}

		// SEC-GO-004 signal: check whether the file references http.ResponseWriter
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "ResponseWriter" {
			if id, ok := sel.X.(*ast.Ident); ok {
				if _, isHTTP := httpAliases[id.Name]; isHTTP {
					usesHTTPResponseWriter = true
				}
			}
		} else if hasDotHTTP {
			if id, ok := n.(*ast.Ident); ok && id.Name == "ResponseWriter" {
				usesHTTPResponseWriter = true
			}
		}

		// SEC-GO-001: InsecureSkipVerify: true in tls.Config literal or field assignment
		switch node := n.(type) {
		case *ast.CompositeLit:
			if sel, ok := node.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Config" {
				if id, ok := sel.X.(*ast.Ident); ok {
					if _, isTLS := tlsAliases[id.Name]; isTLS {
						for _, elt := range node.Elts {
							kv, ok := elt.(*ast.KeyValueExpr)
							if !ok {
								continue
							}
							key, ok := kv.Key.(*ast.Ident)
							if !ok || key.Name != "InsecureSkipVerify" {
								continue
							}
							if val, ok := kv.Value.(*ast.Ident); ok && val.Name == "true" {
								addFinding(
									"SEC-GO-001",
									model.SevHigh,
									fset.Position(kv.Pos()).Line,
									"TLS verification disabled (InsecureSkipVerify: true)",
									"Setting InsecureSkipVerify: true on tls.Config bypasses certificate validation and exposes requests to MITM attacks.",
									"Remove InsecureSkipVerify: true and load trusted CA certificates via tls.Config.RootCAs.",
								)
							}
						}
					}
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "InsecureSkipVerify" || i >= len(node.Rhs) {
					continue
				}
				if val, ok := node.Rhs[i].(*ast.Ident); ok && val.Name == "true" {
					addFinding(
						"SEC-GO-001",
						model.SevHigh,
						fset.Position(node.Pos()).Line,
						"TLS verification disabled (InsecureSkipVerify = true)",
						"Assigning InsecureSkipVerify = true bypasses certificate validation and exposes requests to MITM attacks.",
						"Remove the override and configure trusted CA certificates via RootCAs instead.",
					)
				}
			}
		case *ast.CallExpr:
			// SEC-GO-002: exec.Command("sh", "-c", nonLiteral) / cmd / powershell
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok {
					if _, isExec := execAliases[id.Name]; isExec {
						if line, flagged := checkShellExecCall(fset, sel.Sel.Name, node.Args); flagged {
							addFinding(
								"SEC-GO-002",
								model.SevHigh,
								line,
								"Shell wrapper invoked with dynamic argument",
								"Passing non-literal commands to a shell via exec.Command/CommandContext can allow OS command injection.",
								"Invoke the target executable directly with a separate argument slice instead of wrapping it in sh/cmd/powershell.",
							)
						}
					}
				}
			}
		}
		return true
	})

	// SEC-GO-003: dynamic SQL strings in Query/Exec/QueryRow/Prepare (per function scope)
	ast.Inspect(file, func(n ast.Node) bool {
		var body *ast.BlockStmt
		switch fn := n.(type) {
		case *ast.FuncDecl:
			body = fn.Body
		case *ast.FuncLit:
			body = fn.Body
		default:
			return true
		}
		if body == nil {
			return true
		}

		taintedSQL := collectTaintedSQLVars(body, fmtAliases)
		ast.Inspect(body, func(inner ast.Node) bool {
			call, ok := inner.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			argIdx, ok := sqlQueryArgIndex(sel.Sel.Name)
			if !ok || argIdx >= len(call.Args) {
				return true
			}
			if isDynamicSQL(call.Args[argIdx], fmtAliases, taintedSQL) {
				addFinding(
					"SEC-GO-003",
					model.SevCritical,
					fset.Position(call.Pos()).Line,
					fmt.Sprintf("Dynamic SQL string passed to %s()", sel.Sel.Name),
					"Building SQL statements with '+' concatenation or fmt.Sprintf can expose the query to SQL injection.",
					"Use parameterized queries ($1, $2 or ?) and pass dynamic values as separate arguments.",
				)
			}
			return true
		})
		return true
	})

	// SEC-GO-004: text/template imported in file handling http.ResponseWriter
	if usesHTTPResponseWriter {
		for _, imp := range textTmplImports {
			addFinding(
				"SEC-GO-004",
				model.SevWarn,
				imp.line,
				"text/template used alongside http.ResponseWriter",
				"text/template does not auto-escape HTML output, which can introduce XSS when writing HTTP responses.",
				"Switch the import from 'text/template' to 'html/template' for HTML responses.",
			)
		}
	}

	// SEC-GO-005: weak cryptographic hash imports (crypto/md5, crypto/sha1)
	for _, imp := range weakCryptoImports {
		algo := "MD5"
		if imp.path == "crypto/sha1" {
			algo = "SHA-1"
		}
		addFinding(
			"SEC-GO-005",
			model.SevWarn,
			imp.line,
			fmt.Sprintf("Weak cryptographic hash package imported (%s)", imp.path),
			fmt.Sprintf("%s is vulnerable to collision attacks and unsuitable for security-sensitive hashing or signatures.", algo),
			"Use crypto/sha256 (or higher) for integrity digests, and bcrypt/argon2/scrypt for password hashing.",
		)
	}

	return findings, ignoredCount, true
}

func checkShellExecCall(fset *token.FileSet, method string, args []ast.Expr) (int, bool) {
	offset := -1
	switch method {
	case "Command":
		offset = 0
	case "CommandContext":
		offset = 1
	default:
		return 0, false
	}
	if len(args) < offset+3 {
		return 0, false
	}
	shellRaw, ok := stringLitValue(args[offset])
	if !ok {
		return 0, false
	}
	flagRaw, ok := stringLitValue(args[offset+1])
	if !ok {
		return 0, false
	}

	shell := strings.TrimSuffix(strings.ToLower(filepath.Base(shellRaw)), ".exe")
	flag := strings.ToLower(strings.TrimSpace(flagRaw))

	isShellWrapper := false
	positionalSafe := false
	switch shell {
	case "sh", "bash", "zsh", "ash", "dash":
		isShellWrapper = flag == "-c"
		positionalSafe = true
	case "cmd":
		isShellWrapper = flag == "/c"
	case "powershell", "pwsh":
		isShellWrapper = flag == "-c" || flag == "-command"
	}
	if !isShellWrapper {
		return 0, false
	}

	if positionalSafe {
		cmdArg := args[offset+2]
		if _, isLit := stringLitValue(cmdArg); !isLit {
			return fset.Position(cmdArg.Pos()).Line, true
		}
		return 0, false
	}

	// cmd /c and powershell -Command concatenate trailing arguments into the command string.
	for _, cmdArg := range args[offset+2:] {
		if _, isLit := stringLitValue(cmdArg); !isLit {
			return fset.Position(cmdArg.Pos()).Line, true
		}
	}
	return 0, false
}

func sqlQueryArgIndex(method string) (int, bool) {
	switch method {
	case "Query", "Exec", "QueryRow", "Prepare":
		return 0, true
	case "QueryContext", "ExecContext", "QueryRowContext", "PrepareContext":
		return 1, true
	default:
		return -1, false
	}
}

func collectTaintedSQLVars(body *ast.BlockStmt, fmtAliases map[string]struct{}) map[string]struct{} {
	sqlVars := make(map[string]struct{})
	tainted := make(map[string]struct{})

	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		if assign.Tok == token.ADD_ASSIGN {
			for i, lhs := range assign.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name == "_" || i >= len(assign.Rhs) {
					continue
				}
				rhs := assign.Rhs[i]
				if exprHasSQLKeyword(rhs) {
					sqlVars[id.Name] = struct{}{}
				}
				if _, isSQL := sqlVars[id.Name]; isSQL && !isAllStringLiterals(rhs) {
					tainted[id.Name] = struct{}{}
				} else if isDynamicSQL(rhs, fmtAliases, tainted) {
					tainted[id.Name] = struct{}{}
				}
			}
			return true
		}

		for i, lhs := range assign.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Name == "_" || i >= len(assign.Rhs) {
				continue
			}
			rhs := assign.Rhs[i]
			if exprHasSQLKeyword(rhs) {
				sqlVars[id.Name] = struct{}{}
			}
			if isDynamicSQL(rhs, fmtAliases, tainted) {
				tainted[id.Name] = struct{}{}
			}
		}
		return true
	})
	return tainted
}

func isDynamicSQL(expr ast.Expr, fmtAliases map[string]struct{}, tainted map[string]struct{}) bool {
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return false
		}
		if isAllStringLiterals(e) {
			return false
		}
		return exprHasSQLKeyword(e.X) || exprHasSQLKeyword(e.Y)
	case *ast.CallExpr:
		sel, ok := e.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Sprintf" || len(e.Args) == 0 {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok {
			return false
		}
		if _, isFmt := fmtAliases[pkg.Name]; !isFmt {
			return false
		}
		if len(e.Args) == 1 {
			return isDynamicSQL(e.Args[0], fmtAliases, tainted)
		}
		return exprHasSQLKeyword(e.Args[0])
	case *ast.Ident:
		_, ok := tainted[e.Name]
		return ok
	case *ast.ParenExpr:
		return isDynamicSQL(e.X, fmtAliases, tainted)
	default:
		return false
	}
}

func isAllStringLiterals(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.BasicLit:
		return e.Kind == token.STRING
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return false
		}
		return isAllStringLiterals(e.X) && isAllStringLiterals(e.Y)
	case *ast.ParenExpr:
		return isAllStringLiterals(e.X)
	default:
		return false
	}
}

func exprHasSQLKeyword(expr ast.Expr) bool {
	if lit, ok := stringLitValue(expr); ok {
		return reSQLKeyword.MatchString(lit)
	}
	if bin, ok := expr.(*ast.BinaryExpr); ok && bin.Op == token.ADD {
		return exprHasSQLKeyword(bin.X) || exprHasSQLKeyword(bin.Y)
	}
	return false
}

func stringLitValue(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	val, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return val, true
}

func defaultPackageName(pkgPath string) string {
	if idx := strings.LastIndex(pkgPath, "/"); idx >= 0 && idx+1 < len(pkgPath) {
		return pkgPath[idx+1:]
	}
	return pkgPath
}

func isLineIgnored(lines []string, lineNum int, ruleID string) bool {
	if lineNum < 1 || lineNum > len(lines) {
		return false
	}
	cur := parseIgnoreDirective(lines[lineNum-1])
	if cur.Matches(ruleID) {
		return true
	}
	if lineNum >= 2 {
		prevLine := strings.TrimSpace(lines[lineNum-2])
		if isPureCommentLine(prevLine) {
			return parseIgnoreDirective(prevLine).Matches(ruleID)
		}
	}
	return false
}
