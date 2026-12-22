// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// rules describe the kinds of finding that a SARIF file can hold. The levels
// stay at warning or below, and the severities below 7, so that GitHub does not
// stop a change by itself.
var rules = []struct{ kind, id, title, level, severity string }{
	{"old", "weak-method", "Old setting or hash that is weak today", "warning", "5.0"},
	{"small", "small-rsa-key", "Key that is too small and weak today", "warning", "5.0"},
	{"expiry", "certificate-expiry", "Certificate that expired or ends soon", "note", "2.0"},
	{"agreement", "classical-key-exchange", "Key exchange that a large quantum computer could break", "note", "3.0"},
	{"key", "classical-key", "Key that a large quantum computer could break", "note", "3.0"},
	{"signature", "classical-signature", "Signature that a large quantum computer could break", "note", "3.0"},
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID            string    `json:"id"`
	Short         sarifText `json:"shortDescription"`
	Full          sarifText `json:"fullDescription"`
	Help          sarifText `json:"help"`
	Configuration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties struct {
		Tags     []string `json:"tags"`
		Severity string   `json:"security-severity"`
	} `json:"properties"`
}

type sarifLocation struct {
	Physical struct {
		Artifact struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification"`
}

type sarifResult struct {
	Rule          string             `json:"ruleId"`
	RuleIndex     int                `json:"ruleIndex"`
	Level         string             `json:"level"`
	Message       sarifText          `json:"message"`
	Locations     []sarifLocation    `json:"locations"`
	Fingerprints  map[string]string  `json:"partialFingerprints,omitempty"`
	BaselineState string             `json:"baselineState,omitempty"`
	Suppressions  []sarifSuppression `json:"suppressions,omitempty"`
}

type sarifNotice struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifInvocation struct {
	Successful bool          `json:"executionSuccessful"`
	Notices    []sarifNotice `json:"toolExecutionNotifications"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name    string      `json:"name"`
			Version string      `json:"semanticVersion"`
			URI     string      `json:"informationUri"`
			Rules   []sarifRule `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  map[string]int    `json:"properties"`
}

// AtRiskProperty counts the results that can stop a job: not about a date,
// not ignored, not in a test or copied library folder and not in the baseline.
// The GitHub Action reads it.
const AtRiskProperty = "quantum-check/at-risk"

// DatesProperty counts the findings with an official date that has passed, when
// --dates was given.
const DatesProperty = "quantum-check/passed-dates"

// SARIF gives the findings that say what to do, in the format that GitHub and
// other tools show beside the code. What is unknown stays in the other reports,
// because it needs a question and not a change. The folder is where the checked
// files are in the repository.
func SARIF(run *engine.Run, folder string) ([]byte, error) {
	var out sarifRun
	driver := &out.Tool.Driver
	driver.Name, driver.Version, driver.URI = "Quantum Check", run.Build, "https://github.com/cybrsoldier/quantum-check"
	index := map[string]int{}
	for i, rule := range rules {
		index[rule.kind] = i
		entry := sarifRule{ID: rule.id, Short: sarifText{rule.title}, Full: sarifText{rule.title + "."}, Help: sarifText{stepText(rule.kind)}}
		entry.Configuration.Level = rule.level
		entry.Properties.Tags, entry.Properties.Severity = []string{"security", "cryptography"}, rule.severity
		driver.Rules = append(driver.Rules, entry)
	}
	out.Results = []sarifResult{}
	atRisk := 0
	seen := map[string]int{} // Identical lines in one file are told apart by their order.
	for _, item := range run.Observations {
		for _, kind := range stepsFor(item) {
			i, known := index[kind]
			if !known {
				continue
			}
			message := item.Algorithm + ": " + item.Reason
			if kind == "expiry" {
				message = "Certificate: " + expiryNote(item.Expiry, item.NotAfter, run.StartedAt)
			}
			var place sarifLocation
			place.Physical.Artifact.URI = (&url.URL{Path: path.Join(folder, item.Locator)}).EscapedPath()
			place.Physical.Region.StartLine = max(item.Line, 1)
			if item.ReplaceWith != "" && kind != "expiry" {
				message = strings.TrimSuffix(message, ".") + ". Suggested replacement: " + item.ReplaceWith
			}
			if item.RuleSource != "" {
				note := ruleNote(item)
				message = strings.TrimSuffix(message, ".") + ". " + strings.ToUpper(note[:1]) + note[1:]
			}
			if !item.Ignored && item.IgnoreUntil != "" {
				ended := endedNote(item)
				message = strings.TrimSuffix(message, ".") + ". " + strings.ToUpper(ended[:1]) + ended[1:]
			}
			result := sarifResult{Rule: rules[i].id, RuleIndex: i, Level: rules[i].level,
				Message: sarifText{strings.TrimSuffix(message, ".") + ". " + stepText(kind)}, Locations: []sarifLocation{place}}
			if item.MatchKey != "" {
				// The kind keeps the date of a certificate apart from its key.
				key := item.MatchKey + "/" + kind
				seen[key]++
				result.Fingerprints = map[string]string{"quantumCheck/v1": key + ":" + strconv.Itoa(seen[key])}
			}
			if item.New != nil {
				result.BaselineState = map[bool]string{true: "new", false: "unchanged"}[*item.New]
			}
			switch {
			case item.Ignored && item.IgnoredBy == "comment":
				result.Suppressions = []sarifSuppression{{"inSource", "Ignored in the code" + untilNote(item) + ": " + item.IgnoreReason}}
			case item.Ignored:
				result.Suppressions = []sarifSuppression{{"external", "Ignored" + untilNote(item) + ": " + item.IgnoreReason}}
			case !run.Counts(item):
				result.Suppressions = []sarifSuppression{{"external", "Not counted: " + contextNote[item.Context]}}
			}
			if kind != "expiry" && run.Gates(item) {
				atRisk++
			}
			out.Results = append(out.Results, result)
		}
	}
	call := sarifInvocation{Successful: true, Notices: []sarifNotice{}}
	if gaps := len(run.Coverage.Skipped); gaps != 0 {
		call.Notices = append(call.Notices, sarifNotice{"note", sarifText{fmt.Sprintf("Parts that could not be checked: %d. The text report names them.", gaps)}})
	}
	out.Invocations = []sarifInvocation{call}
	out.Properties = map[string]int{AtRiskProperty: atRisk}
	if run.OfficialDates != nil {
		out.Properties[DatesProperty] = run.OfficialDates.Passed
	}
	data, err := json.MarshalIndent(struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}{"https://json.schemastore.org/sarif-2.1.0.json", "2.1.0", []sarifRun{out}}, "", "  ")
	return append(data, '\n'), err
}
