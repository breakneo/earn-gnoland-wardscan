// Package analyzer implements WardScan's deterministic Gno 1.0 AST security
// static analysis engine (rules WS-001 through WS-012).
package analyzer

// RulesVersion identifies the active WardScan deterministic ruleset version.
const RulesVersion = "v1.0.0"

// Severity represents a finding's security impact level.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

// Rule describes one deterministic security rule in WardScan.
type Rule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
}

// Finding represents a single concrete rule violation pinned to a source line.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Column      int      `json:"column"`
	Snippet     string   `json:"snippet"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
}

// Summary aggregates finding counts by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// ScanResult is the complete deterministic output of scanning one Gno bundle.
type ScanResult struct {
	PkgPath       string    `json:"pkg_path"`
	Source        string    `json:"source"`
	SourceSHA256  string    `json:"source_sha256"`
	RulesVersion  string    `json:"rules_version"`
	FilesScanned  int       `json:"files_scanned"`
	Score         int       `json:"score"`
	Grade         string    `json:"grade"`
	Summary       Summary   `json:"summary"`
	Findings      []Finding `json:"findings"`
	ParseWarnings []string  `json:"parse_warnings,omitempty"`
}

var ruleCatalog = []Rule{
	{
		ID:          "WS-001",
		Title:       "Unsafe Runtime Stack-Walking Import",
		Severity:    SeverityCritical,
		Category:    "Unsafe Runtime",
		CWE:         "CWE-287",
		Description: "Importing chain/runtime/unsafe exposes ambient stack-walking primitives (OriginCaller, OriginSend, PreviousRealm) that are vulnerable to cross-realm MITM and confused-deputy attacks.",
		Remediation: "Remove chain/runtime/unsafe and derive caller identity from cur.Previous() with wardguard.AssertOriginCall(cur.Previous()) or banker.NewBanker(banker.BankerTypeOriginSend, cur).",
	},
	{
		ID:          "WS-002",
		Title:       "Class 1a/1b Realm Capability Leakage or Caching",
		Severity:    SeverityCritical,
		Category:    "Threat Class 1a/1b",
		CWE:         "CWE-269",
		Description: "Passing the live cur realm capability to an untrusted function/callback or caching cur/cur.Previous()/RealmSend banker in package-level state grants irrevocable spending or identity authority.",
		Remediation: "Never pass live cur to untrusted callees or store cur/cur.Previous()/banker in package globals; pass read-only cur.Previous() or explicit address values instead.",
	},
	{
		ID:          "WS-003",
		Title:       "Class 2 Caller Address Spoofing Parameter",
		Severity:    SeverityCritical,
		Category:    "Threat Class 2",
		CWE:         "CWE-290",
		Description: "An exported mutating realm function accepts an explicit caller/sender/owner/from address parameter instead of deriving the authenticated caller from cur.Previous().Address().",
		Remediation: "Remove the user-supplied caller address parameter and read caller := cur.Previous().Address() inside the crossing function.",
	},
	{
		ID:          "WS-004",
		Title:       "Unguarded Banker Fund Outflow",
		Severity:    SeverityCritical,
		Category:    "Banker Authorization",
		CWE:         "CWE-862",
		Description: "SendCoins, IssueCoin, or RemoveCoin is executed without verifying caller authorization (owner, realm caller, EOA origin, or caller-scoped balance ownership).",
		Remediation: "Guard fund movement with wardguard.AssertOwner(cur.Previous(), owner) or caller-bound balance verification before calling SendCoins.",
	},
	{
		ID:          "WS-005",
		Title:       "Class 3 Open Interface or Callback Injection",
		Severity:    SeverityHigh,
		Category:    "Threat Class 3",
		CWE:         "CWE-470",
		Description: "An exported mutating realm function accepts an open interface (such as an unverified banker.Banker or custom oracle interface) or untrusted callback, enabling spoofed implementations or DoS.",
		Remediation: "Validate banker parameters with banker.IsCanonical(bk) / wardguard.AssertCanonicalBanker(bk), or replace open interfaces with concrete trusted types.",
	},
	{
		ID:          "WS-006",
		Title:       "Class 4 Missing Crossing Realm on State Mutation",
		Severity:    SeverityHigh,
		Category:    "Threat Class 4",
		CWE:         "CWE-285",
		Description: "An exported realm function mutates package-level state without declaring a crossing realm first parameter (cur realm), breaking Gno 1.0 cross-realm authority boundaries.",
		Remediation: "Add cur realm as the first parameter of every exported state-mutating realm function and enforce caller checks via cur.Previous().",
	},
	{
		ID:          "WS-007",
		Title:       "Unsanitized Render() Markdown/HTML Injection",
		Severity:    SeverityHigh,
		Category:    "Render XSS",
		CWE:         "CWE-79",
		Description: "Render(path string) interpolates raw path input or unsanitized user-controlled strings directly into Markdown/HTML output, enabling link/image spoofing, table breakout, or XSS.",
		Remediation: "Sanitize all untrusted strings before rendering using wardguard.SanitizeMarkdown, wardguard.SanitizeTableCell, or wardguard.EscapeSVGText.",
	},
	{
		ID:          "WS-008",
		Title:       "Checks-Effects-Interactions (CEI) Violation",
		Severity:    SeverityHigh,
		Category:    "Banker & CEI",
		CWE:         "CWE-841",
		Description: "External coin transfer via SendCoins occurs before updating internal realm accounting state, creating reentrancy and inconsistent-state risk.",
		Remediation: "Update all internal balances and state variables before invoking banker.SendCoins (Checks-Effects-Interactions pattern).",
	},
	{
		ID:          "WS-009",
		Title:       "Predictable Block/Time Pseudo-Randomness",
		Severity:    SeverityMedium,
		Category:    "Weak PRNG",
		CWE:         "CWE-330",
		Description: "runtime.ChainHeight() or time.Now() is used to derive randomness (modulo/selection), which validators and transaction senders can predict or manipulate.",
		Remediation: "Use a commit-reveal protocol or verifiable off-chain randomness beacon instead of block height or timestamp.",
	},
	{
		ID:          "WS-010",
		Title:       "Unbounded Storage Growth DoS",
		Severity:    SeverityMedium,
		Category:    "Storage DoS",
		CWE:         "CWE-400",
		Description: "An exported mutating function appends or writes unbounded strings/slices into package-level state without enforcing length or capacity limits.",
		Remediation: "Enforce explicit maximum sizes via wardguard.CheckMaxLen and cap slice growth before mutating persistent state.",
	},
	{
		ID:          "WS-011",
		Title:       "Sensitive Panic Disclosure or Missing Positive Amount Guard",
		Severity:    SeverityMedium,
		Category:    "Input & Error Hygiene",
		CWE:         "CWE-20",
		Description: "A panic message exposes sensitive internal identifiers/secrets, or an exported value-transfer function fails to reject zero/negative amounts.",
		Remediation: "Return generic panic messages without secret material and guard numeric amounts with amount <= 0 checks or wardguard.CheckRange.",
	},
	{
		ID:          "WS-012",
		Title:       "Missing Exported Doc Comment or Hardcoded Address Literal",
		Severity:    SeverityLow,
		Category:    "Code Hygiene",
		CWE:         "CWE-798",
		Description: "An exported function lacks a documentation comment, or a hardcoded bech32 Gno address literal is embedded in non-test contract code.",
		Remediation: "Document every exported entrypoint and initialize governance/admin addresses via deployment configuration or constructor logic.",
	},
}

// AllRules returns a copy of all 12 deterministic WardScan rules.
func AllRules() []Rule {
	out := make([]Rule, len(ruleCatalog))
	copy(out, ruleCatalog)
	return out
}

// LookupRule returns the rule definition for id (e.g. "WS-001").
func LookupRule(id string) (Rule, bool) {
	for _, r := range ruleCatalog {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// ComputeScoreAndGrade calculates the 0..100 score and letter grade from summary counts.
func ComputeScoreAndGrade(s Summary) (int, string) {
	score := 100 - s.Critical*30 - s.High*15 - s.Medium*8 - s.Low*3
	if score < 0 {
		score = 0
	}
	return score, GradeForScore(score)
}

// GradeForScore maps a 0..100 security score to a letter grade matching wardscan.gno.
func GradeForScore(score int) string {
	switch {
	case score >= 95:
		return "A+"
	case score >= 85:
		return "A"
	case score >= 70:
		return "B"
	case score >= 50:
		return "C"
	default:
		return "F"
	}
}
