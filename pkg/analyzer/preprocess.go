package analyzer

import (
	"regexp"
	"strings"
)

// legacyFuncCrossingRe handles legacy Gno 0.9 `func Name(...) crossing()` signatures
// if encountered in older repositories, normalizing them while preserving line count.
var legacyFuncCrossingRe = regexp.MustCompile(`(?m)^(\s*func\s+(?:\([^)]*\)\s*)?[A-Za-z_]\w*\s*\([^)]*\))\s+crossing\s*\(\s*\)\s*(\{)`)

// PreprocessGnoSource normalizes Gno-specific syntax edge cases into valid Go
// syntax accepted by go/parser while strictly preserving 1-to-1 line numbers.
// Note that Gno 1.0 RC0 constructs (`cur realm`, `_ realm`, `address`,
// `cross(cur)`, `revive(fn)`, `crossing()`) are already syntactically valid Go.
func PreprocessGnoSource(src string) string {
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	// Convert any legacy `func Foo() crossing() {` into `func Foo() { crossing();`
	// on the exact same line so line numbers never shift.
	norm = legacyFuncCrossingRe.ReplaceAllString(norm, "$1 $2 crossing();")
	return norm
}
