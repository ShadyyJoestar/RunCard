package scanner

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

const weakCryptoRuleID = "SEC-GO-005"

// refineWeakCryptoImportFindings corrects the import-only signal emitted by the
// first AST pass. An import is not itself a vulnerable operation: only direct
// use of the weak digest APIs (New or Sum) is reported.
//
// The standard TOTP/HOTP form hmac.New(sha1.New, key) is explicitly recognized.
// RFC 6238 specifies HMAC-SHA-1 for HOTP/TOTP and permits SHA-256/SHA-512
// alternatives. This scanner therefore does not label that callback as a raw
// SHA-1 digest operation.
func refineWeakCryptoImportFindings(rootDir string, findings []model.Finding) []model.Finding {
	if len(findings) == 0 {
		return findings
	}

	out := make([]model.Finding, 0, len(findings))
	cache := make(map[string]weakCryptoUseResult)

	for _, finding := range findings {
		if finding.ID != weakCryptoRuleID || finding.Source != "ast" {
			out = append(out, finding)
			continue
		}

		pkgPath := weakCryptoPackageFromTitle(finding.Title)
		if pkgPath == "" {
			// Fail closed: if the original finding cannot be classified, retain it.
			out = append(out, finding)
			continue
		}

		cacheKey := filepath.Clean(finding.File) + "|" + pkgPath
		result, ok := cache[cacheKey]
		if !ok {
			absPath := filepath.Join(rootDir, filepath.FromSlash(finding.File))
			result = findWeakCryptoUse(absPath, pkgPath)
			cache[cacheKey] = result
		}

		if result.err != nil {
			// Do not silently suppress a warning if the file changed or could not
			// be re-parsed between the initial AST scan and this refinement pass.
			out = append(out, finding)
			continue
		}
		if result.line == 0 {
			// The package was imported, but no direct weak digest API was used.
			// HMAC-SHA-1 as a TOTP/HOTP hash callback also lands here by design.
			continue
		}

		algo := "MD5"
		if pkgPath == "crypto/sha1" {
			algo = "SHA-1"
		}
		finding.Line = result.line
		finding.Title = fmt.Sprintf("Direct weak digest API usage detected (%s)", pkgPath)
		finding.Message = fmt.Sprintf(
			"A direct %s digest API call was found. %s collision resistance is unsuitable for new security-sensitive hashing, signatures, or integrity decisions. HMAC-SHA-1 used as the hash callback for TOTP/HOTP is not reported by this rule.",
			pkgPath,
			algo,
		)
		finding.Fix = "Use crypto/sha256 or crypto/sha512 for new integrity digests. For password storage, use a dedicated password-hashing algorithm such as Argon2id, bcrypt, or scrypt."
		out = append(out, finding)
	}

	return out
}

type weakCryptoUseResult struct {
	line int
	err  error
}

func weakCryptoPackageFromTitle(title string) string {
	switch {
	case strings.Contains(title, "crypto/md5"):
		return "crypto/md5"
	case strings.Contains(title, "crypto/sha1"):
		return "crypto/sha1"
	default:
		return ""
	}
}

func findWeakCryptoUse(absPath, targetPackage string) weakCryptoUseResult {
	src, err := os.ReadFile(absPath)
	if err != nil {
		return weakCryptoUseResult{err: err}
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, absPath, src, parser.ParseComments)
	if err != nil {
		return weakCryptoUseResult{err: err}
	}

	weakAliases := make(map[string]string)
	hmacAliases := make(map[string]struct{})
	for _, imp := range file.Imports {
		pkgPath, unquoteErr := strconv.Unquote(imp.Path.Value)
		if unquoteErr != nil {
			continue
		}

		alias := defaultPackageName(pkgPath)
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		if alias == "_" || alias == "." {
			continue
		}

		switch pkgPath {
		case "crypto/md5", "crypto/sha1":
			weakAliases[alias] = pkgPath
		case "crypto/hmac":
			hmacAliases[alias] = struct{}{}
		}
	}

	// The hash constructor is a function value in hmac.New(sha1.New, key),
	// not a direct call to sha1.New(). Record that exact selector expression
	// as an approved HMAC callback before checking direct digest API usage.
	safeHMACCallbacks := make(map[token.Pos]struct{})
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}

		fun, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || fun.Sel.Name != "New" {
			return true
		}
		hmacIdent, ok := fun.X.(*ast.Ident)
		if !ok {
			return true
		}
		if _, isHMAC := hmacAliases[hmacIdent.Name]; !isHMAC {
			return true
		}

		hashFn, ok := call.Args[0].(*ast.SelectorExpr)
		if !ok || hashFn.Sel.Name != "New" {
			return true
		}
		hashPkg, ok := hashFn.X.(*ast.Ident)
		if !ok || weakAliases[hashPkg.Name] != "crypto/sha1" {
			return true
		}

		safeHMACCallbacks[hashFn.Pos()] = struct{}{}
		return true
	})

	firstUnsafeLine := 0
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}

		pkgIdent, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if weakAliases[pkgIdent.Name] != targetPackage {
			return true
		}
		if sel.Sel.Name != "New" && sel.Sel.Name != "Sum" {
			return true
		}

		if targetPackage == "crypto/sha1" && sel.Sel.Name == "New" {
			if _, approved := safeHMACCallbacks[sel.Pos()]; approved {
				return true
			}
		}

		line := fset.Position(sel.Pos()).Line
		if line > 0 && (firstUnsafeLine == 0 || line < firstUnsafeLine) {
			firstUnsafeLine = line
		}
		return true
	})

	return weakCryptoUseResult{line: firstUnsafeLine}
}
