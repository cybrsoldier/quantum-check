// SPDX-License-Identifier: Apache-2.0

package report

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// questions.json is the list of official post-quantum questionnaire
// questions shared with the Cyber Soldier Quantum platform. It holds codes,
// groups and links only, never the question text. Each question's support
// is scan, platform or input, and scan_modes says which scans can give
// evidence for a scan question.
//
//go:embed questions.json
var questionFile []byte

type questionList struct {
	Lists []struct {
		Code      string `json:"code"`
		Short     string `json:"short"`
		Title     string `json:"title"`
		Publisher string `json:"publisher"`
		Published string `json:"published"`
		Link      string `json:"link"`
		Questions []struct {
			Code    string   `json:"code"`
			Support string   `json:"support"`
			Modes   []string `json:"scan_modes"`
		} `json:"questions"`
	} `json:"lists"`
}

// QuestionCounts says, for one kind of scan, how many official questions
// it can give evidence for, how many only another kind of scan can, how
// many need the platform (and which), and how many only the organization
// can answer.
type QuestionCounts struct {
	Total, Scan, OtherScan, Platform, Input int
	PlatformCodes                           []string
}

func officialQuestionCounts(mode string) (QuestionCounts, error) {
	if readsFiles(mode) {
		mode = "code" // It reads the same kinds of files.
	}
	var file questionList
	if err := json.Unmarshal(questionFile, &file); err != nil {
		return QuestionCounts{}, err
	}
	var counts QuestionCounts
	for _, list := range file.Lists {
		var codes []string
		for _, question := range list.Questions {
			counts.Total++
			switch question.Support {
			case "scan":
				if len(question.Modes) == 0 {
					return QuestionCounts{}, fmt.Errorf("question %s %s names no scan", list.Code, question.Code)
				}
				if slices.Contains(question.Modes, mode) {
					counts.Scan++
				} else {
					counts.OtherScan++
				}
			case "platform":
				counts.Platform++
				codes = append(codes, question.Code)
			case "input":
				counts.Input++
			default:
				return QuestionCounts{}, fmt.Errorf("question %s %s has unknown support %q", list.Code, question.Code, question.Support)
			}
		}
		if len(codes) > 0 {
			name := list.Short
			if name == "" {
				name = list.Code
			}
			counts.PlatformCodes = append(counts.PlatformCodes, name+" "+strings.Join(codes, ", "))
		}
	}
	return counts, nil
}

// questionLine is the report's count of official questions. It promises evidence only,
// never an answer, and never says compliant.
func questionLine(mode string, partial bool) string {
	counts, err := officialQuestionCounts(mode)
	if err != nil || counts.Total == 0 || counts.Scan == 0 { // The lists were not matched to a check of an SSH or mail server.
		return ""
	}
	kind := "A scan like this"
	if mode == "web" {
		kind = "A website scan like this"
	}
	line := fmt.Sprintf("\nOfficial questions: %s can give evidence for up to %d of the %d post quantum questions in the ASD and AUSCERT vendor lists.",
		kind, counts.Scan, counts.Total)
	if counts.OtherScan > 0 {
		line += fmt.Sprintf(" A code scan can give evidence for %d more.", counts.OtherScan)
	}
	line += fmt.Sprintf(" %d more need the dated plan in Cyber Soldier Quantum (%s), and %d need your own answers. Evidence is not an answer: a person reviews each one.\n",
		counts.Platform, strings.Join(counts.PlatformCodes, "; "), counts.Input)
	if partial {
		line += "This scan has coverage gaps, so its evidence is partial.\n"
	}
	return line
}
