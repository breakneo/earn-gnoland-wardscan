package analyzer

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/wardscan/wardscan/pkg/fetcher"
)

var (
	// Matches 40-char bech32 Gno addresses inside address("g1...") calls.
	gnoAddrLiteralRe = regexp.MustCompile(`^g1[a-z0-9]{38}$`)

	// Suspicious caller-spoofing parameter names for WS-003 (Class 2).
	spoofParamNames = map[string]bool{
		"caller":    true,
		"sender":    true,
		"owner":     true,
		"from":      true,
		"author":    true,
		"actor":     true,
		"initiator": true,
		"signer":    true,
		"user":      true,
	}

	// Numeric transfer parameter names checked by WS-011.
	amountParamNames = map[string]bool{
		"amount": true,
		"amt":    true,
		"units":  true,
		"payout": true,
		"value":  true,
	}

	// Sensitive panic keywords for WS-011.
	sensitivePanicKeywords = []string{
		"secret", "token", "password", "passwd", "mnemonic", "privkey", "private", "apikey",
	}

	// Sanitizer function names recognized by WS-007.
	sanitizerFuncs = map[string]bool{
		"SanitizeMarkdown":  true,
		"SanitizeTableCell": true,
		"EscapeSVGText":     true,
		"EscapeString":      true,
		"QueryEscape":       true,
		"PathEscape":        true,
		"Itoa":              true,
		"FormatInt":         true,
		"FormatUint":        true,
		"FormatBool":        true,
		"escapeJSON":        true,
	}

	// Bounds check helper names recognized by WS-010 / WS-011.
	boundsGuardFuncs = map[string]bool{
		"CheckMaxLen":    true,
		"CheckRange":     true,
		"AssertMinSent":  true,
		"AssertMinCoins": true,
	}
)

type parsedFile struct {
	name  string
	lines []string
	fset  *token.FileSet
	file  *ast.File
}

type pkgContext struct {
	bundle        *fetcher.SourceBundle
	files         []parsedFile
	pkgVars       map[string]bool
	pkgSlices     map[string]bool
	pkgStrings    map[string]bool
	ifaceTypes    map[string]bool
	isRealm       bool
	parseWarnings []string
}

// AnalyzeBundle runs all 12 deterministic AST security rules over bundle.
func AnalyzeBundle(bundle *fetcher.SourceBundle) *ScanResult {
	ctx := buildPkgContext(bundle)
	var findings []Finding
	seen := make(map[string]bool)

	add := func(pf parsedFile, pos token.Pos, ruleID, msg string) {
		r, ok := LookupRule(ruleID)
		if !ok {
			return
		}
		p := pf.fset.Position(pos)
		key := fmt.Sprintf("%s:%s:%d:%s", ruleID, pf.name, p.Line, msg)
		if seen[key] {
			return
		}
		seen[key] = true
		snippet := ""
		if p.Line >= 1 && p.Line <= len(pf.lines) {
			snippet = strings.TrimSpace(pf.lines[p.Line-1])
		}
		findings = append(findings, Finding{
			RuleID:      r.ID,
			Title:       r.Title,
			Severity:    r.Severity,
			Category:    r.Category,
			CWE:         r.CWE,
			File:        pf.name,
			Line:        p.Line,
			Column:      p.Column,
			Snippet:     snippet,
			Message:     msg,
			Remediation: r.Remediation,
		})
	}

	for _, pf := range ctx.files {
		checkWS001UnsafeImport(pf, add)
		checkWS012HardcodedAddr(pf, add)

		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			checkWS002RealmLeak(ctx, pf, fn, add)
			checkWS003CallerSpoof(ctx, pf, fn, add)
			checkWS004UnguardedFundFlow(ctx, pf, fn, add)
			checkWS005OpenInterface(ctx, pf, fn, add)
			checkWS006MissingCrossing(ctx, pf, fn, add)
			checkWS007RenderXSS(ctx, pf, fn, add)
			checkWS008CEIViolation(ctx, pf, fn, add)
			checkWS009WeakPRNG(pf, fn, add)
			checkWS010UnboundedStorage(ctx, pf, fn, add)
			checkWS011PanicAndAmounts(ctx, pf, fn, add)
			checkWS012MissingDoc(pf, fn, add)
		}
	}

	// Deterministic ordering: Severity desc, then File, Line, RuleID.
	sevRank := map[Severity]int{
		SeverityCritical: 0,
		SeverityHigh:     1,
		SeverityMedium:   2,
		SeverityLow:      3,
	}
	sort.Slice(findings, func(i, j int) bool {
		if sevRank[findings[i].Severity] != sevRank[findings[j].Severity] {
			return sevRank[findings[i].Severity] < sevRank[findings[j].Severity]
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	var summary Summary
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			summary.Critical++
		case SeverityHigh:
			summary.High++
		case SeverityMedium:
			summary.Medium++
		case SeverityLow:
			summary.Low++
		}
	}
	summary.Total = len(findings)
	score, grade := ComputeScoreAndGrade(summary)

	return &ScanResult{
		PkgPath:       bundle.PkgPath,
		Source:        bundle.Source,
		SourceSHA256:  bundle.SourceSHA256,
		RulesVersion:  RulesVersion,
		FilesScanned:  len(bundle.Files),
		Score:         score,
		Grade:         grade,
		Summary:       summary,
		Findings:      findings,
		ParseWarnings: ctx.parseWarnings,
	}
}

func buildPkgContext(bundle *fetcher.SourceBundle) *pkgContext {
	ctx := &pkgContext{
		bundle:     bundle,
		pkgVars:    make(map[string]bool),
		pkgSlices:  make(map[string]bool),
		pkgStrings: make(map[string]bool),
		ifaceTypes: make(map[string]bool),
	}

	hasCrossingOrRender := false
	for _, sf := range bundle.Files {
		fset := token.NewFileSet()
		src := PreprocessGnoSource(sf.Content)
		f, err := parser.ParseFile(fset, sf.Name, src, parser.ParseComments)
		if err != nil {
			ctx.parseWarnings = append(ctx.parseWarnings, fmt.Sprintf("%s: %v", sf.Name, err))
			continue
		}
		pf := parsedFile{
			name:  sf.Name,
			lines: strings.Split(src, "\n"),
			fset:  fset,
			file:  f,
		}
		ctx.files = append(ctx.files, pf)

		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.ValueSpec:
						if d.Tok == token.VAR {
							for _, id := range s.Names {
								ctx.pkgVars[id.Name] = true
								if isSliceType(s.Type) {
									ctx.pkgSlices[id.Name] = true
								}
								if isStringOrStringSliceType(s.Type) {
									ctx.pkgStrings[id.Name] = true
								}
							}
						}
					case *ast.TypeSpec:
						if _, ok := s.Type.(*ast.InterfaceType); ok {
							ctx.ifaceTypes[s.Name.Name] = true
						}
					}
				}
			case *ast.FuncDecl:
				if d.Name.Name == "Render" || hasRealmFirstParam(d) {
					hasCrossingOrRender = true
				}
			}
		}
	}

	// Determine whether target is a realm (/r/) vs pure package (/p/).
	pkg := bundle.PkgPath
	switch {
	case strings.Contains(pkg, "/p/") || strings.HasPrefix(pkg, "p/"):
		ctx.isRealm = false
	case strings.Contains(pkg, "/r/") || strings.HasPrefix(pkg, "r/"):
		ctx.isRealm = true
	default:
		ctx.isRealm = hasCrossingOrRender || len(ctx.pkgVars) > 0
	}
	return ctx
}

type addFindingFn func(pf parsedFile, pos token.Pos, ruleID, msg string)

// WS-001: chain/runtime/unsafe import.
func checkWS001UnsafeImport(pf parsedFile, add addFindingFn) {
	for _, imp := range pf.file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if path == "chain/runtime/unsafe" {
			add(pf, imp.Pos(), "WS-001", `imports forbidden "chain/runtime/unsafe" stack-walking package`)
		}
	}
}

// WS-002: Class 1a/1b cur realm leakage, Previous() caching, or RealmSend banker persistence.
func checkWS002RealmLeak(ctx *pkgContext, pf parsedFile, fn *ast.FuncDecl, add addFindingFn) {
	realmParam := firstRealmParamName(fn)

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if realmParam == "" {
				return true
			}
			// Check if live `cur` is passed directly as an argument to a call.
			callee := exprString(node.Fun)
			if isAllowedCurCallee(callee) {
				return true
			}
			for _, arg := range node.Args {
				if id, ok := arg.(*ast.Ident); ok && id.Name == realmParam {
					add(pf, node.Pos(), "WS-002", fmt.Sprintf("live realm capability %q passed to untrusted/external call %q", realmParam, callee))
				}
			}
		case *ast.AssignStmt:
			for idx, lhs := range node.Lhs {
				lhsName := rootIdentName(lhs)
				if !ctx.pkgVars[lhsName] {
					continue
				}
				if idx >= len(node.Rhs) {
					continue
				}
				rhs := exprString(node.Rhs[idx])
				if realmParam != "" && (rhs == realmParam || rhs == realmParam+".Previous()" || strings.HasSuffix(rhs, ".Previous()")) {
					add(pf, node.Pos(), "WS-002", fmt.Sprintf("caches realm handle %q in package-level variable %q", rhs, lhsName))
				}
				if strings.Contains(rhs, "NewBanker(") && (strings.Contains(rhs, "BankerTypeRealmSend") || strings.Contains(rhs, "BankerTypeRealmIssue")) {
					add(pf, node.Pos(), "WS-002", fmt.Sprintf("persists irrevocable spending banker in package-level variable %q", lhsName))
				}
			}
		}
		return true
	})
}

func isAllowedCurCallee(callee string) bool {
	if callee == "cross" || callee == "banker.NewBanker" || strings.HasSuffix(callee, ".AssertMinSent") {
		return true
	}
	return false
}

// WS-003: Class 2 explicit caller/sender/owner address parameter in exported realm mutating/crossing func.
func checkWS003CallerSpoof(ctx *pkgContext, pf parsedFile, fn *ast.FuncDecl, add addFindingFn) {
	if !ctx.isRealm || !fn.Name.IsExported() || fn.Recv != nil {
		return
	}
	if !hasRealmFirstParam(fn) && !funcMutatesPkgVars(ctx, fn.Body) && !funcCallsFundTransfer(fn.Body) {
		return
	}
	// Exempt dedicated admin/ownership rotation setters that explicitly verify caller.
	lowerName := strings.ToLower(fn.Name.Name)
	if (strings.Contains(lowerName, "setowner") || strings.Contains(lowerName, "transferowner") || strings.Contains(lowerName, "setadmin")) &&
		funcHasAuthCheck(fn.Body) {
		return
	}
	if fn.Type.Params == nil {
		return
	}
	for _, field := range fn.Type.Params.List {
		if exprString(field.Type) != "address" {
			continue
		}
		for _, name := range field.Names {
			lowerParam := strings.ToLower(name.Name)
			// Standard GRC20 TransferFrom takes an allowance owner `from` parameter.
			if lowerName == "transferfrom" && lowerParam == "from" {
				continue
			}
			if spoofParamNames[lowerParam] {
				add(pf, name.Pos(), "WS-003", fmt.Sprintf("exported function %s trusts explicit %q address parameter instead of cur.Previous().Address()", fn.Name.Name, name.Name))
			}
		}
	}
}

// WS-004: Unguarded SendCoins / IssueCoin / RemoveCoin.
func checkWS004UnguardedFundFlow(ctx *pkgContext, pf parsedFile, fn *ast.FuncDecl, add addFindingFn) {
	if !ctx.isRealm {
		return
	}
	hasAuth := funcHasAuthCheck(fn.Body)
	if hasAuth {
		return
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name == "SendCoins" || sel.Sel.Name == "IssueCoin" || sel.Sel.Name == "RemoveCoin" {
			add(pf, call.Pos(), "WS-004", fmt.Sprintf("%s calls %s without caller authorization or balance-ownership guard", fn.Name.Name, sel.Sel.Name))
		}
		return true
	})
}

// WS-005: Class 3 exported mutating realm function accepting open interface or callback param.
func checkWS005OpenInterface(ctx *pkgContext, pf parsedFile, fn *ast.FuncDecl, add addFindingFn) {
	if !ctx.isRealm || !fn.Name.IsExported() || fn.Recv != nil {
		return
	}
	if !funcMutatesPkgVars(ctx, fn.Body) && !funcCallsFundTransfer(fn.Body) && !hasRealmFirstParam(fn) {
		return
	}
	if fn.Type.Params == nil {
		return
	}

	hasCanonicalCheck := bodyContainsCall(fn.Body, "IsCanonical") || bodyContainsCall(fn.Body, "AssertCanonicalBanker")
	for _, field := range fn.Type.Params.List {
		typeStr := exprString(field.Type)
		switch {
		case typeStr == "banker.Banker" || typeStr == "Banker":
			if !hasCanonicalCheck {
				add(pf, field.Pos(), "WS-005", fmt.Sprintf("%s accepts open banker.Banker interface without banker.IsCanonical check", fn.Name.Name))
			}
		case ctx.ifaceTypes[typeStr] || typeStr == "any" || typeStr == "interface{}":
			add(pf, field.Pos(), "WS-005", fmt.Sprintf("%s accepts open interface parameter of type %q enabling spoofed substitution", fn.Name.Name, typeStr))
		case isFuncType(field.Type):
			add(pf, field.Pos(), "WS-005", fmt.Sprintf("%s accepts untrusted callback function parameter (%s) in crossing/mutating entrypoint", fn.Name.Name, typeStr))
		}
	}
}

// WS-006: Class 4 exported state-mutating realm function missing crossing cur realm parameter.
func checkWS006MissingCrossing(ctx *pkgContext, pf parsedFile, fn *ast.FuncDecl, add addFindingFn) {
	if !ctx.isRealm || !fn.Name.IsExported() || fn.Recv != nil {
		return
	}
	if fn.Name.Name == "Render" || fn.Name.Name == "init" {
		return
	}
	if hasRealmFirstParam(fn) || bodyContainsCall(fn.Body, "crossing") {
		return
	}
	if funcMutatesPkgVars(ctx, fn.Body) || funcCallsFundTransfer(fn.Body) {
		add(pf, fn.Pos(), "WS-006", fmt.Sprintf("exported state-mutating realm function %s is missing crossing `cur realm` first parameter", fn.Name.Name))
	}
}

// WS-007: Render(path string) unsanitized Markdown/HTML injection.
func checkWS007RenderXSS(ctx *pkgContext, pf parsedFile, fn *ast.FuncDecl, add addFindingFn) {
	if fn.Name.Name != "Render" || fn.Recv != nil {
		return
	}
	pathParam := ""
	if fn.Type.Params != nil && len(fn.Type.Params.List) > 0 && len(fn.Type.Params.List[0].Names) > 0 {
		pathParam = fn.Type.Params.List[0].Names[0].Name
	}

	tainted := make(map[string]bool)
	if pathParam != "" {
		tainted[pathParam] = true
	}
	for v := range ctx.pkgStrings {
		tainted[v] = true
	}

	// Track loop variables ranging over tainted/package slices and unsanitized copies.
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.RangeStmt:
			if id, ok := node.X.(*ast.Ident); ok && (tainted[id.Name] || ctx.pkgSlices[id.Name]) {
				if val, ok := node.Value.(*ast.Ident); ok && val.Name != "_" {
					tainted[val.Name] = true
				}
			}
		case *ast.AssignStmt:
			for i, rhs := range node.Rhs {
				if i >= len(node.Lhs) {
					continue
				}
				lhsID, ok := node.Lhs[i].(*ast.Ident)
				if !ok {
					continue
				}
				if exprUsesTaintedUnsanitized(rhs, tainted) {
					tainted[lhsID.Name] = true
				}
			}
		}
		return true
	})

	// Check WriteString / Sprintf / return statements for unsanitized tainted strings.
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if sel.Sel.Name == "WriteString" || sel.Sel.Name == "Sprintf" || sel.Sel.Name == "Sprint" {
				for _, arg := range node.Args {
					if exprUsesTaintedUnsanitized(arg, tainted) {
						add(pf, node.Pos(), "WS-007", fmt.Sprintf("Render writes unsanitized input (%s) directly into Markdown/HTML output", exprString(arg)))
					}
				}
			}
		case *ast.ReturnStmt:
			for _, res := range node.Results {
				if exprUsesTaintedUnsanitized(res, tainted) {
					add(pf, node.Pos(), "WS-007", fmt.Sprintf("Render returns unsanitized input (%s) directly in Markdown/HTML output", exprString(res)))
				}
			}
		}
		return true
	})
}

func exprUsesTaintedUnsanitized(expr ast.Expr, tainted map[string]bool) bool {
	if expr == nil {
		return false
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return tainted[e.Name]
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return exprUsesTaintedUnsanitized(e.X, tainted) || exprUsesTaintedUnsanitized(e.Y, tainted)
		}
		return false
	case *ast.ParenExpr:
		return exprUsesTaintedUnsanitized(e.X, tainted)
	case *ast.CallExpr:
		name := callBaseName(e.Fun)
		if sanitizerFuncs[name] {
			return false
		}
		// Helper render functions like renderHome() / renderNotFound(...) manage their own sanitization;
		// only propagate taint through string manipulation primitives.
		if name == "TrimSpace" || name == "TrimPrefix" || name == "TrimSuffix" || name == "ToLower" || name == "ToUpper" || name == "Join" {
			for _, a := range e.Args {
				if exprUsesTaintedUnsanitized(a, tainted) {
					return true
				}
			}
		}
		return false
	case *ast.IndexExpr:
		return exprUsesTaintedUnsanitized(e.X, tainted)
	default:
		return false
	}
}

// WS-008: Checks-Effects-Interactions (CEI) violation — SendCoins before state mutation.
func checkWS008CEIViolation(ctx *pkgContext, pf parsedFile, fn *ast.FuncDecl, add addFindingFn) {
	if !ctx.isRealm {
		return
	}
	var firstSendPos token.Pos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "SendCoins" {
				if firstSendPos == token.NoPos || call.Pos() < firstSendPos {
					firstSendPos = call.Pos()
				}
			}
		}
		return true
	})
	if firstSendPos == token.NoPos {
		return
	}

	// Flag any package-level state write strictly after firstSendPos.
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Pos() <= firstSendPos {
				return true
			}
			for _, lhs := range node.Lhs {
				name := rootIdentName(lhs)
				if ctx.pkgVars[name] {
					add(pf, node.Pos(), "WS-008", fmt.Sprintf("%s mutates state variable %q after SendCoins (CEI violation)", fn.Name.Name, name))
				}
			}
		case *ast.IncDecStmt:
			if node.Pos() <= firstSendPos {
				return true
			}
			name := rootIdentName(node.X)
			if ctx.pkgVars[name] {
				add(pf, node.Pos(), "WS-008", fmt.Sprintf("%s mutates state variable %q after SendCoins (CEI violation)", fn.Name.Name, name))
			}
		}
		return true
	})
}

// WS-009: Predictable block/time pseudo-randomness.
func checkWS009WeakPRNG(pf parsedFile, fn *ast.FuncDecl, add addFindingFn) {
	tainted := make(map[string]bool)
	var timeOrHeightPos token.Pos

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range node.Rhs {
				s := exprString(rhs)
				if strings.Contains(s, "ChainHeight()") || strings.Contains(s, "time.Now()") {
					if i < len(node.Lhs) {
						if id, ok := node.Lhs[i].(*ast.Ident); ok {
							tainted[id.Name] = true
						}
					}
					if timeOrHeightPos == token.NoPos {
						timeOrHeightPos = node.Pos()
					}
				}
			}
		case *ast.BinaryExpr:
			if node.Op == token.REM {
				xs := exprString(node.X)
				if strings.Contains(xs, "ChainHeight()") || strings.Contains(xs, "time.Now()") || exprRefsAny(node.X, tainted) {
					add(pf, node.Pos(), "WS-009", fmt.Sprintf("%s derives predictable randomness from block height/time via modulo (%s)", fn.Name.Name, exprString(node)))
				}
			}
		}
		return true
	})

	lowerFn := strings.ToLower(fn.Name.Name)
	if timeOrHeightPos != token.NoPos && (strings.Contains(lowerFn, "rand") || strings.Contains(lowerFn, "rng") || strings.Contains(lowerFn, "lottery") || strings.Contains(lowerFn, "winner") || strings.Contains(lowerFn, "roll") || strings.Contains(lowerFn, "draw")) {
		add(pf, timeOrHeightPos, "WS-009", fmt.Sprintf("%s uses block height/time inside selection/randomness logic", fn.Name.Name))
	}
}

// WS-010: Unbounded string/slice storage growth DoS.
func checkWS010UnboundedStorage(ctx *pkgContext, pf parsedFile, fn *ast.FuncDecl, add addFindingFn) {
	if !ctx.isRealm || !fn.Name.IsExported() || fn.Recv != nil {
		return
	}
	stringOrSliceParams := make(map[string]bool)
	if fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			t := exprString(field.Type)
			if t == "string" || strings.HasPrefix(t, "[]") {
				for _, name := range field.Names {
					stringOrSliceParams[name.Name] = true
				}
			}
		}
	}

	hasMaxLenGuard := bodyContainsAnyCall(fn.Body, boundsGuardFuncs)
	checkedLenVars := collectLenCheckedVars(fn.Body)

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, lhs := range assign.Lhs {
			lhsName := rootIdentName(lhs)
			if !ctx.pkgVars[lhsName] || i >= len(assign.Rhs) {
				continue
			}
			rhs := assign.Rhs[i]
			call, isCall := rhs.(*ast.CallExpr)
			if isCall && exprString(call.Fun) == "append" {
				// Check if any string/slice param is appended without length guard.
				flaggedParam := false
				for _, arg := range call.Args[1:] {
					if id, ok := arg.(*ast.Ident); ok && stringOrSliceParams[id.Name] {
						if !hasMaxLenGuard && !checkedLenVars[id.Name] {
							add(pf, assign.Pos(), "WS-010", fmt.Sprintf("%s appends unbounded input %q to persistent slice %q without max-length check", fn.Name.Name, id.Name, lhsName))
							flaggedParam = true
						}
					}
				}
				if !flaggedParam && !hasMaxLenGuard && !checkedLenVars[lhsName] {
					add(pf, assign.Pos(), "WS-010", fmt.Sprintf("%s appends to persistent slice %q with no capacity or bounds guard", fn.Name.Name, lhsName))
				}
			}
		}
		return true
	})
}

// WS-011: Sensitive panic disclosure OR missing non-positive amount check.
func checkWS011PanicAndAmounts(ctx *pkgContext, pf parsedFile, fn *ast.FuncDecl, add addFindingFn) {
	// 1. Sensitive panic disclosure.
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || exprString(call.Fun) != "panic" {
			return true
		}
		for _, arg := range call.Args {
			lower := strings.ToLower(exprString(arg))
			for _, kw := range sensitivePanicKeywords {
				if strings.Contains(lower, kw) {
					add(pf, call.Pos(), "WS-011", fmt.Sprintf("panic expression in %s may expose sensitive material (%q)", fn.Name.Name, kw))
					break
				}
			}
		}
		return true
	})

	// 2. Missing positive-amount validation in exported transfer/balance functions.
	if !ctx.isRealm || !fn.Name.IsExported() || fn.Recv != nil || fn.Type.Params == nil {
		return
	}
	if !funcCallsFundTransfer(fn.Body) && !funcHasSubAssign(fn.Body) {
		return
	}
	if bodyContainsCall(fn.Body, "CheckRange") || bodyContainsCall(fn.Body, "AssertMinSent") {
		return
	}
	for _, field := range fn.Type.Params.List {
		t := exprString(field.Type)
		if t != "int64" && t != "int" {
			continue
		}
		for _, name := range field.Names {
			if !amountParamNames[strings.ToLower(name.Name)] {
				continue
			}
			if !hasPositiveCheckForVar(fn.Body, name.Name) {
				add(pf, name.Pos(), "WS-011", fmt.Sprintf("%s uses numeric parameter %q in fund/balance transfer without rejecting zero or negative values", fn.Name.Name, name.Name))
			}
		}
	}
}

// WS-012a: Missing doc comment on exported function.
func checkWS012MissingDoc(pf parsedFile, fn *ast.FuncDecl, add addFindingFn) {
	if !fn.Name.IsExported() || fn.Recv != nil {
		return
	}
	if fn.Doc == nil || strings.TrimSpace(fn.Doc.Text()) == "" {
		add(pf, fn.Pos(), "WS-012", fmt.Sprintf("exported function %s is missing a documentation comment", fn.Name.Name))
	}
}

// WS-012b: Hardcoded address("g1...") literal in non-test code.
func checkWS012HardcodedAddr(pf parsedFile, add addFindingFn) {
	ast.Inspect(pf.file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || exprString(call.Fun) != "address" || len(call.Args) != 1 {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		if gnoAddrLiteralRe.MatchString(val) {
			add(pf, call.Pos(), "WS-012", fmt.Sprintf("hardcoded Gno address literal %q embedded in contract source", val))
		}
		return true
	})
}

// --- AST helpers ---

func hasRealmFirstParam(fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil || len(fn.Type.Params.List) == 0 {
		return false
	}
	return exprString(fn.Type.Params.List[0].Type) == "realm"
}

func firstRealmParamName(fn *ast.FuncDecl) string {
	if !hasRealmFirstParam(fn) {
		return ""
	}
	names := fn.Type.Params.List[0].Names
	if len(names) == 0 || names[0].Name == "_" {
		return ""
	}
	return names[0].Name
}

func isSliceType(expr ast.Expr) bool {
	_, ok := expr.(*ast.ArrayType)
	return ok
}

func isStringOrStringSliceType(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	s := exprString(expr)
	return s == "string" || s == "[]string"
}

func isFuncType(expr ast.Expr) bool {
	_, ok := expr.(*ast.FuncType)
	return ok
}

func funcMutatesPkgVars(ctx *pkgContext, body *ast.BlockStmt) bool {
	mutated := false
	ast.Inspect(body, func(n ast.Node) bool {
		if mutated {
			return false
		}
		switch node := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if ctx.pkgVars[rootIdentName(lhs)] {
					mutated = true
					return false
				}
			}
		case *ast.IncDecStmt:
			if ctx.pkgVars[rootIdentName(node.X)] {
				mutated = true
				return false
			}
		}
		return true
	})
	return mutated
}

func funcCallsFundTransfer(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "SendCoins" || sel.Sel.Name == "IssueCoin" || sel.Sel.Name == "RemoveCoin" {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func funcHasSubAssign(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && a.Tok == token.SUB_ASSIGN {
			found = true
			return false
		}
		return true
	})
	return found
}

func funcHasAuthCheck(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			name := callBaseName(node.Fun)
			switch name {
			case "AssertOriginCall", "AssertOwner", "AssertRealmCaller", "AssertOwnedBy", "IsUserCall", "Previous":
				found = true
				return false
			default:
				lower := strings.ToLower(name)
				if strings.Contains(lower, "assertadmin") || strings.Contains(lower, "assertisadmin") || strings.Contains(lower, "assertowner") || strings.Contains(lower, "requireowner") {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func bodyContainsCall(body *ast.BlockStmt, name string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok && callBaseName(call.Fun) == name {
			found = true
			return false
		}
		return true
	})
	return found
}

func bodyContainsAnyCall(body *ast.BlockStmt, names map[string]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok && names[callBaseName(call.Fun)] {
			found = true
			return false
		}
		return true
	})
	return found
}

func collectLenCheckedVars(body *ast.BlockStmt) map[string]bool {
	out := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		if bin.Op != token.GTR && bin.Op != token.GEQ && bin.Op != token.LSS && bin.Op != token.LEQ {
			return true
		}
		for _, side := range []ast.Expr{bin.X, bin.Y} {
			if call, ok := side.(*ast.CallExpr); ok && exprString(call.Fun) == "len" && len(call.Args) == 1 {
				out[rootIdentName(call.Args[0])] = true
			}
		}
		return true
	})
	return out
}

func hasPositiveCheckForVar(body *ast.BlockStmt, varName string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		bin, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		xs := exprString(bin.X)
		ys := exprString(bin.Y)
		isZeroOrMin := func(s string) bool {
			ls := strings.ToLower(s)
			return s == "0" || s == "1" || strings.Contains(ls, "min")
		}
		if (xs == varName && isZeroOrMin(ys)) || (ys == varName && isZeroOrMin(xs)) {
			if bin.Op == token.LEQ || bin.Op == token.LSS || bin.Op == token.GTR || bin.Op == token.GEQ {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func exprRefsAny(expr ast.Expr, vars map[string]bool) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && vars[id.Name] {
			found = true
			return false
		}
		return true
	})
	return found
}

func rootIdentName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.IndexExpr:
		return rootIdentName(e.X)
	case *ast.SelectorExpr:
		return rootIdentName(e.X)
	default:
		return ""
	}
}

func callBaseName(fun ast.Expr) string {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	default:
		return ""
	}
}

func exprString(expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.BasicLit:
		return e.Value
	case *ast.SelectorExpr:
		return exprString(e.X) + "." + e.Sel.Name
	case *ast.CallExpr:
		args := make([]string, len(e.Args))
		for i, a := range e.Args {
			args[i] = exprString(a)
		}
		return exprString(e.Fun) + "(" + strings.Join(args, ", ") + ")"
	case *ast.BinaryExpr:
		return exprString(e.X) + " " + e.Op.String() + " " + exprString(e.Y)
	case *ast.UnaryExpr:
		return e.Op.String() + exprString(e.X)
	case *ast.ParenExpr:
		return "(" + exprString(e.X) + ")"
	case *ast.IndexExpr:
		return exprString(e.X) + "[" + exprString(e.Index) + "]"
	case *ast.StarExpr:
		return "*" + exprString(e.X)
	case *ast.ArrayType:
		return "[]" + exprString(e.Elt)
	case *ast.MapType:
		return "map[" + exprString(e.Key) + "]" + exprString(e.Value)
	case *ast.InterfaceType:
		return "interface{}"
	case *ast.FuncType:
		return "func(...)"
	default:
		return ""
	}
}
