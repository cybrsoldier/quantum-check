// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestOfficialQuestionCounts(t *testing.T) {
	codes := []string{"ASD q09, q10, q16, q28", "AUSCERT q04, q05"}
	for mode, want := range map[string]QuestionCounts{
		"code": {Total: 39, Scan: 8, OtherScan: 0, Platform: 6, Input: 25, PlatformCodes: codes},
		"web":  {Total: 39, Scan: 3, OtherScan: 5, Platform: 6, Input: 25, PlatformCodes: codes},
	} {
		counts, err := officialQuestionCounts(mode)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(counts, want) {
			t.Fatalf("%s counts = %+v", mode, counts)
		}
	}
}

func TestJSONReportUnchangedByQuestionCount(t *testing.T) {
	var out bytes.Buffer
	if err := Write(&out, &engine.Run{Mode: "code"}, "json"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "questions") {
		t.Fatal("the JSON report changed")
	}
}
