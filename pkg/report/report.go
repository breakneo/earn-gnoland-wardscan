// Package report renders WardScan scan results into colored terminal text,
// Markdown, JSON, SARIF 2.1.0, dynamic SVG badges, and SubmitReport commands.
package report

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"strconv"
	"strings"

	"github.com/wardscan/wardscan/pkg/analyzer"
	"github.com/wardscan/wardscan/pkg/fetcher"
)

// DefaultRegistryPath is the live WardScan on-chain attestation realm on Gno.land Mainnet & Onyx.
const DefaultRegistryPath = "gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan"

// BadgeSVG generates an inline SVG security grade badge for grade and score.
func BadgeSVG(grade string, score int) string {
	color := "#ef4444"
	switch grade {
	case "A+":
		color = "#10b981"
	case "A":
		color = "#22c55e"
	case "B":
		color = "#eab308"
	case "C":
		color = "#f97316"
	}
	safeGrade := html.EscapeString(grade)
	right := fmt.Sprintf("%s (%d/100)", safeGrade, score)
	return `<svg xmlns="http://www.w3.org/2000/svg" width="188" height="24" role="img" aria-label="WardScan ` + right + `">` +
		`<rect width="84" height="24" rx="4" fill="#1e293b"/>` +
		`<rect x="80" width="108" height="24" rx="4" fill="` + color + `"/>` +
		`<rect x="80" width="6" height="24" fill="` + color + `"/>` +
		`<text x="42" y="16" fill="#f8fafc" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700" text-anchor="middle">WardScan</text>` +
		`<text x="134" y="16" fill="#0f172a" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700" text-anchor="middle">` + right + `</text>` +
		`</svg>`
}

// BadgeDataURI returns a CSP-compatible data:image/svg+xml;base64 URI.
func BadgeDataURI(grade string, score int) string {
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(BadgeSVG(grade, score)))
}

// BuildSummaryText produces a concise attestation summary bounded under 512 bytes.
func BuildSummaryText(res *analyzer.ScanResult) string {
	if res.Summary.Total == 0 {
		return fmt.Sprintf("Clean AST scan across %d file(s): 0 findings (Grade %s, %d/100).", res.FilesScanned, res.Grade, res.Score)
	}
	ruleSet := make([]string, 0, len(res.Findings))
	seen := make(map[string]bool)
	for _, f := range res.Findings {
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			ruleSet = append(ruleSet, f.RuleID)
		}
	}
	summary := fmt.Sprintf(
		"Detected %d finding(s) [C:%d H:%d M:%d L:%d] across %d file(s); rules: %s.",
		res.Summary.Total, res.Summary.Critical, res.Summary.High, res.Summary.Medium, res.Summary.Low,
		res.FilesScanned, strings.Join(ruleSet, ","),
	)
	if len(summary) > 480 {
		summary = summary[:477] + "..."
	}
	return summary
}

// BuildAttestCommand generates a ready-to-run gnokey maketx call command to
// submit res to the on-chain WardScan attestation registry. Empty chainID and
// rpcURL default to Gno.land Mainnet (gnoland-1 / https://rpc.gno.land:443),
// and providing only one automatically matches the counterpart for Mainnet/Onyx.
func BuildAttestCommand(res *analyzer.ScanResult, registryPath, chainID, rpcURL, keyName string) string {
	if strings.TrimSpace(registryPath) == "" {
		registryPath = DefaultRegistryPath
	}
	chainID = strings.TrimSpace(chainID)
	rpcURL = strings.TrimRight(strings.TrimSpace(rpcURL), "/")

	switch {
	case chainID == "" && rpcURL == "":
		chainID = fetcher.DefaultMainnetChainID
		rpcURL = fetcher.DefaultMainnetRPC
	case chainID == "":
		inferred := fetcher.InferNetworkFromRPC(rpcURL)
		chainID = inferred.ChainID
	case rpcURL == "":
		if cfg, err := fetcher.ResolveNetwork(chainID); err == nil {
			chainID = cfg.ChainID
			rpcURL = cfg.RPCURL
		} else {
			rpcURL = fetcher.DefaultMainnetRPC
		}
	default:
		if cfg, err := fetcher.ResolveNetwork(chainID); err == nil {
			chainID = cfg.ChainID
		}
	}

	if strings.TrimSpace(keyName) == "" {
		keyName = "wardscan"
	}
	summary := strings.ReplaceAll(BuildSummaryText(res), `"`, `'`)
	return fmt.Sprintf(
		`gnokey maketx call -pkgpath %q -func SubmitReport -args %q -args %q -args %q -args %q -args %q -args %q -args %q -args %q -args %q -gas-fee 1000000ugnot -gas-wanted 10000000 -broadcast -chainid %q -remote %q %s`,
		registryPath,
		res.PkgPath,
		res.SourceSHA256,
		strconv.Itoa(res.Score),
		strconv.Itoa(res.Summary.Critical),
		strconv.Itoa(res.Summary.High),
		strconv.Itoa(res.Summary.Medium),
		strconv.Itoa(res.Summary.Low),
		summary,
		res.RulesVersion,
		chainID,
		rpcURL,
		keyName,
	)
}

// FormatText formats a ScanResult for terminal display.
func FormatText(res *analyzer.ScanResult, useColor bool) string {
	cReset, cBold, cDim, cRed, cYellow, cCyan, cGreen := "", "", "", "", "", "", ""
	if useColor {
		cReset = "\033[0m"
		cBold = "\033[1m"
		cDim = "\033[2m"
		cRed = "\033[31m"
		cYellow = "\033[33m"
		cCyan = "\033[36m"
		cGreen = "\033[32m"
	}

	gradeColor := cRed
	switch res.Grade {
	case "A+", "A":
		gradeColor = cGreen
	case "B", "C":
		gradeColor = cYellow
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%sWardScan Security Report%s (%s)\n", cBold, cReset, res.RulesVersion)
	fmt.Fprintf(&b, "  Target  : %s\n", res.PkgPath)
	fmt.Fprintf(&b, "  Source  : %s (%d file(s))\n", res.Source, res.FilesScanned)
	fmt.Fprintf(&b, "  SHA-256 : %s\n", res.SourceSHA256)
	fmt.Fprintf(&b, "  Score   : %s%s%d/100 (Grade %s)%s\n", cBold, gradeColor, res.Score, res.Grade, cReset)
	fmt.Fprintf(&b, "  Summary : Critical=%d  High=%d  Medium=%d  Low=%d  Total=%d\n",
		res.Summary.Critical, res.Summary.High, res.Summary.Medium, res.Summary.Low, res.Summary.Total)

	if len(res.Findings) == 0 {
		fmt.Fprintf(&b, "\n%sPASS:%s Zero security findings detected.\n", cGreen, cReset)
		return b.String()
	}

	b.WriteString("\nFindings:\n")
	for i, f := range res.Findings {
		sc := cCyan
		switch f.Severity {
		case analyzer.SeverityCritical:
			sc = cRed
		case analyzer.SeverityHigh:
			sc = cRed
		case analyzer.SeverityMedium:
			sc = cYellow
		}
		fmt.Fprintf(&b, "  %d. %s[%s]%s %s%s%s (%s) — %s:%d:%d\n",
			i+1, sc, f.Severity, cReset, cBold, f.RuleID, cReset, f.Title, f.File, f.Line, f.Column)
		fmt.Fprintf(&b, "     Issue : %s\n", f.Message)
		if f.Snippet != "" {
			fmt.Fprintf(&b, "     Code  : %s%s%s\n", cDim, f.Snippet, cReset)
		}
		fmt.Fprintf(&b, "     Fix   : %s\n", f.Remediation)
	}
	return b.String()
}

// FormatMarkdown renders a ScanResult as GitHub/gnoweb Markdown.
func FormatMarkdown(res *analyzer.ScanResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# WardScan Report: `%s`\n\n", res.PkgPath)
	fmt.Fprintf(&b, "![WardScan %s](%s)\n\n", res.Grade, BadgeDataURI(res.Grade, res.Score))
	b.WriteString("| Field | Value |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| Score / Grade | **%d/100 (%s)** |\n", res.Score, res.Grade)
	fmt.Fprintf(&b, "| Source SHA-256 | `%s` |\n", res.SourceSHA256)
	fmt.Fprintf(&b, "| Files Scanned | %d |\n", res.FilesScanned)
	fmt.Fprintf(&b, "| Findings (C/H/M/L) | %d / %d / %d / %d |\n", res.Summary.Critical, res.Summary.High, res.Summary.Medium, res.Summary.Low)
	fmt.Fprintf(&b, "| Rules Version | `%s` |\n\n", res.RulesVersion)

	if len(res.Findings) == 0 {
		b.WriteString("> No security issues detected across all 12 deterministic Gno 1.0 AST rules.\n")
		return b.String()
	}

	b.WriteString("## Findings\n\n")
	b.WriteString("| Severity | Rule | Location | Issue |\n| --- | --- | --- | --- |\n")
	for _, f := range res.Findings {
		msg := strings.ReplaceAll(f.Message, "|", "\\|")
		fmt.Fprintf(&b, "| **%s** | `%s` | `%s:%d` | %s |\n", f.Severity, f.RuleID, f.File, f.Line, msg)
	}
	return b.String()
}

// FormatJSON serializes a ScanResult as indented JSON.
func FormatJSON(res *analyzer.ScanResult) (string, error) {
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw) + "\n", nil
}

// FormatSARIF serializes a ScanResult into SARIF 2.1.0 for GitHub Code Scanning.
func FormatSARIF(res *analyzer.ScanResult) (string, error) {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string   `json:"id"`
		Name             string   `json:"name"`
		ShortDescription sarifMsg `json:"shortDescription"`
		FullDescription  sarifMsg `json:"fullDescription"`
		Help             sarifMsg `json:"help"`
		Properties       map[string]any `json:"properties,omitempty"`
	}
	type sarifLocation struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine   int `json:"startLine"`
				StartColumn int `json:"startColumn,omitempty"`
			} `json:"region"`
		} `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string          `json:"ruleId"`
		Level     string          `json:"level"`
		Message   sarifMsg        `json:"message"`
		Locations []sarifLocation `json:"locations"`
	}

	rules := make([]sarifRule, 0, 12)
	for _, r := range analyzer.AllRules() {
		rules = append(rules, sarifRule{
			ID:               r.ID,
			Name:             r.Title,
			ShortDescription: sarifMsg{Text: r.Title},
			FullDescription:  sarifMsg{Text: r.Description},
			Help:             sarifMsg{Text: r.Remediation},
			Properties: map[string]any{
				"category": r.Category,
				"severity": string(r.Severity),
				"tags":     []string{"security", "gno", r.CWE},
			},
		})
	}

	results := make([]sarifResult, 0, len(res.Findings))
	for _, f := range res.Findings {
		level := "note"
		switch f.Severity {
		case analyzer.SeverityCritical, analyzer.SeverityHigh:
			level = "error"
		case analyzer.SeverityMedium:
			level = "warning"
		}
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation.URI = f.File
		loc.PhysicalLocation.Region.StartLine = maxInt(f.Line, 1)
		loc.PhysicalLocation.Region.StartColumn = maxInt(f.Column, 1)
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			Level:     level,
			Message:   sarifMsg{Text: f.Message},
			Locations: []sarifLocation{loc},
		})
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{
			map[string]any{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "WardScan",
						"version":        res.RulesVersion,
						"informationUri": "https://gno.land/r/g18dvczwev9j3dv650rpkqyuw6gtpxzkxks0zhxa/wardscan",
						"rules":          rules,
					},
				},
				"properties": map[string]any{
					"pkgPath":      res.PkgPath,
					"sourceSha256": res.SourceSHA256,
					"score":        res.Score,
					"grade":        res.Grade,
				},
				"results": results,
			},
		},
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw) + "\n", nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
