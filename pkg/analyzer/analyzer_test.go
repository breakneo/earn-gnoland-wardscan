package analyzer

import (
	"path/filepath"
	"testing"

	"github.com/wardscan/wardscan/pkg/fetcher"
)

func scanInline(t *testing.T, pkgPath, code string) *ScanResult {
	t.Helper()
	b := &fetcher.SourceBundle{
		PkgPath:      pkgPath,
		Source:       "inline",
		Files:        []fetcher.SourceFile{{Name: "contract.gno", Content: code}},
		SourceSHA256: fetcher.ComputeCanonicalSHA256([]fetcher.SourceFile{{Name: "contract.gno", Content: code}}),
	}
	res := AnalyzeBundle(b)
	if len(res.ParseWarnings) > 0 {
		t.Fatalf("unexpected parse warnings: %v", res.ParseWarnings)
	}
	return res
}

func hasRule(res *ScanResult, id string) bool {
	for _, f := range res.Findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func TestAllTwelveRulesPositiveAndNegative(t *testing.T) {
	cases := []struct {
		name     string
		ruleID   string
		vulnCode string
		safeCode string
	}{
		{
			name:   "WS-001 unsafe runtime import",
			ruleID: "WS-001",
			vulnCode: `package demo
import "chain/runtime/unsafe"
// Ping reads unsafe origin.
func Ping(cur realm) string { return unsafe.PreviousRealm().PkgPath() }`,
			safeCode: `package demo
// Ping reads cur.Previous safely.
func Ping(cur realm) string { return cur.Previous().PkgPath() }`,
		},
		{
			name:   "WS-002 cur realm leak and cache",
			ruleID: "WS-002",
			vulnCode: `package demo
var cached any
// Leak passes cur externally and caches previous.
func Leak(cur realm, cb func(realm)) { cached = cur.Previous(); cb(cur) }`,
			safeCode: `package demo
var lastAddr address
// Safe stores only the address string value.
func Safe(cur realm) { lastAddr = cur.Previous().Address() }`,
		},
		{
			name:   "WS-003 explicit caller address spoofing",
			ruleID: "WS-003",
			vulnCode: `package demo
var bals = map[address]int64{}
// Debit trusts caller parameter.
func Debit(cur realm, caller address, amount int64) { if amount <= 0 { panic("bad") }; bals[caller] -= amount }`,
			safeCode: `package demo
var bals = map[address]int64{}
// Debit reads authenticated caller from cur.Previous.
func Debit(cur realm, amount int64) { if amount <= 0 { panic("bad") }; caller := cur.Previous().Address(); bals[caller] -= amount }`,
		},
		{
			name:   "WS-004 unguarded SendCoins",
			ruleID: "WS-004",
			vulnCode: `package demo
import ("chain"; "chain/banker")
// Drain sends coins without caller auth.
func Drain(cur realm, to address, amount int64) { if amount <= 0 { panic("bad") }; banker.NewBanker(banker.BankerTypeRealmSend, cur).SendCoins(cur.Address(), to, chain.NewCoins(chain.NewCoin("ugnot", amount))) }`,
			safeCode: `package demo
import ("chain"; "chain/banker")
var owner address
// Withdraw checks owner before sending coins.
func Withdraw(cur realm, to address, amount int64) { if amount <= 0 { panic("bad") }; if cur.Previous().Address() != owner { panic("denied") }; banker.NewBanker(banker.BankerTypeRealmSend, cur).SendCoins(cur.Address(), to, chain.NewCoins(chain.NewCoin("ugnot", amount))) }`,
		},
		{
			name:   "WS-005 open interface parameter",
			ruleID: "WS-005",
			vulnCode: `package demo
import ("chain"; "chain/banker")
// Pay accepts unverified Banker.
func Pay(cur realm, bk banker.Banker, to address, amount int64) { if amount <= 0 || !cur.Previous().IsUserCall() { panic("bad") }; bk.SendCoins(cur.Address(), to, chain.NewCoins(chain.NewCoin("ugnot", amount))) }`,
			safeCode: `package demo
import ("chain"; "chain/banker")
// Pay verifies canonical banker before transfer.
func Pay(cur realm, bk banker.Banker, to address, amount int64) { if amount <= 0 || !cur.Previous().IsUserCall() || !banker.IsCanonical(bk) { panic("bad") }; bk.SendCoins(cur.Address(), to, chain.NewCoins(chain.NewCoin("ugnot", amount))) }`,
		},
		{
			name:   "WS-006 missing crossing cur realm on state mutation",
			ruleID: "WS-006",
			vulnCode: `package demo
var fee int64
// SetFee mutates state without cur realm.
func SetFee(v int64) { fee = v }`,
			safeCode: `package demo
var fee int64
// SetFee mutates state with cur realm crossing.
func SetFee(cur realm, v int64) { fee = v }`,
		},
		{
			name:   "WS-007 Render unsanitized XSS",
			ruleID: "WS-007",
			vulnCode: `package demo
// Render echoes raw path.
func Render(path string) string { return "# Hello " + path }`,
			safeCode: `package demo
// Render sanitizes path before output.
func Render(path string) string { return "# Hello " + SanitizeMarkdown(path) }
func SanitizeMarkdown(s string) string { return s }`,
		},
		{
			name:   "WS-008 CEI violation",
			ruleID: "WS-008",
			vulnCode: `package demo
import ("chain"; "chain/banker")
var bals = map[address]int64{}
// Withdraw sends coins before debiting state.
func Withdraw(cur realm, amount int64) { if amount <= 0 { panic("bad") }; c := cur.Previous().Address(); banker.NewBanker(banker.BankerTypeRealmSend, cur).SendCoins(cur.Address(), c, chain.NewCoins(chain.NewCoin("ugnot", amount))); bals[c] -= amount }`,
			safeCode: `package demo
import ("chain"; "chain/banker")
var bals = map[address]int64{}
// Withdraw debits state before sending coins.
func Withdraw(cur realm, amount int64) { if amount <= 0 { panic("bad") }; c := cur.Previous().Address(); bals[c] -= amount; banker.NewBanker(banker.BankerTypeRealmSend, cur).SendCoins(cur.Address(), c, chain.NewCoins(chain.NewCoin("ugnot", amount))) }`,
		},
		{
			name:   "WS-009 predictable block/time randomness",
			ruleID: "WS-009",
			vulnCode: `package demo
import "chain/runtime"
// Roll uses block height modulo.
func Roll(cur realm) int64 { return runtime.ChainHeight() % 6 }`,
			safeCode: `package demo
import "chain/runtime"
// Height returns block metadata.
func Height() int64 { return runtime.ChainHeight() }`,
		},
		{
			name:   "WS-010 unbounded storage growth",
			ruleID: "WS-010",
			vulnCode: `package demo
var log []string
// Add appends unbounded note.
func Add(cur realm, msg string) { log = append(log, msg) }`,
			safeCode: `package demo
var log []string
// Add checks length before appending.
func Add(cur realm, msg string) { if len(msg) > 100 || len(log) >= 50 { panic("limit") }; log = append(log, msg) }`,
		},
		{
			name:   "WS-011 sensitive panic or missing positive amount check",
			ruleID: "WS-011",
			vulnCode: `package demo
var secretKey = "x"
// Check leaks secret in panic.
func Check(cur realm) { panic("failed with secret: " + secretKey) }`,
			safeCode: `package demo
// Check returns generic panic message.
func Check(cur realm) { panic("unauthorized") }`,
		},
		{
			name:   "WS-012 missing doc comment and hardcoded address",
			ruleID: "WS-012",
			vulnCode: `package demo
var admin = address("g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5")
func Undocumented() address { return admin }`,
			safeCode: `package demo
var admin address
// Admin returns the configured admin address.
func Admin() address { return admin }`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vulnRes := scanInline(t, "gno.land/r/test/demo", tc.vulnCode)
			if !hasRule(vulnRes, tc.ruleID) {
				t.Errorf("expected %s on vulnerable sample, got findings: %+v", tc.ruleID, vulnRes.Findings)
			}
			safeRes := scanInline(t, "gno.land/r/test/demo", tc.safeCode)
			if hasRule(safeRes, tc.ruleID) {
				t.Errorf("unexpected false positive %s on safe sample: %+v", tc.ruleID, safeRes.Findings)
			}
		})
	}
}

func TestRepositoryRealContracts(t *testing.T) {
	root := filepath.Join("..", "..", "contracts")

	// 1. Self-audit of wardguard and wardscan MUST score 100/100 (Grade A+).
	for _, rel := range []string{"p/wardguard", "r/wardscan"} {
		bundle, err := fetcher.LoadLocal(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("LoadLocal(%s): %v", rel, err)
		}
		res := AnalyzeBundle(bundle)
		if len(res.ParseWarnings) > 0 {
			t.Fatalf("%s parse warnings: %v", rel, res.ParseWarnings)
		}
		if res.Score != 100 || res.Grade != "A+" || res.Summary.Total != 0 {
			t.Fatalf("%s expected 100/100 A+ (0 findings), got %d/100 %s (%+v)", rel, res.Score, res.Grade, res.Findings)
		}
	}

	// 2. All 4 vulnerable benchmark realms MUST detect their expected rules.
	benchExpect := map[string][]string{
		"r/wardbench/impersonate":   {"WS-002", "WS-003", "WS-011", "WS-012"},
		"r/wardbench/unsafe_escape": {"WS-001", "WS-004", "WS-008", "WS-011"},
		"r/wardbench/render_xss":    {"WS-007", "WS-010", "WS-011"},
		"r/wardbench/open_iface":    {"WS-004", "WS-005", "WS-006", "WS-008", "WS-009", "WS-010", "WS-011"},
	}

	for rel, expected := range benchExpect {
		bundle, err := fetcher.LoadLocal(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("LoadLocal(%s): %v", rel, err)
		}
		res := AnalyzeBundle(bundle)
		if len(res.ParseWarnings) > 0 {
			t.Fatalf("%s parse warnings: %v", rel, res.ParseWarnings)
		}
		for _, id := range expected {
			if !hasRule(res, id) {
				t.Errorf("%s missing expected rule %s; got findings: %+v", rel, id, res.Findings)
			}
		}
		if res.Score >= 70 {
			t.Errorf("%s vulnerable benchmark scored too high: %d/100 (%s)", rel, res.Score, res.Grade)
		}
	}
}
