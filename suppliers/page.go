// SPDX-License-Identifier: Apache-2.0

package suppliers

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/report"
)

//go:embed page.html
var pageText string

var pageTemplate = template.Must(template.Must(template.New("page").Parse(pageText)).Parse(report.Style()))

type pageRow struct {
	Name, Sizes, Where string
	Cells              []string // One for each column, empty when the list has it not.
}

// With more lists than this, a table is too wide to read or to print, so each
// method says in words where it is.
const mostColumns = 6

type pageGroup struct {
	Title, Text, Kind string
	Rows              []pageRow
}

type pageDate struct{ Until, Name, Source string }

// Headline says the most important thing in one line.
func (j *Joined) Headline() string {
	hit := map[string]bool{}
	for _, row := range j.Rows {
		if row.Risk == Quantum || row.Risk == Weak {
			for _, one := range row.In {
				hit[one.Source] = true
			}
		}
	}
	switch len(hit) {
	case 0:
		return "No list names a method that is weak today or at risk from quantum computers"
	case len(j.Sources):
		if len(j.Sources) == 1 {
			return "The list names methods that will have to be replaced"
		}
		return fmt.Sprintf("All %d lists name methods that will have to be replaced", len(hit))
	case 1:
		return fmt.Sprintf("1 of %d lists names methods that will have to be replaced", len(j.Sources))
	}
	return fmt.Sprintf("%d of %d lists name methods that will have to be replaced", len(hit), len(j.Sources))
}

// HTML gives the result as one page for people who do not read code.
func (j *Joined) HTML(build string, credit bool) ([]byte, error) {
	page := struct {
		Joined               *Joined
		Headline, Date, Tool string
		Groups               []pageGroup
		Dates                []pageDate
		Asks                 []*Source
		Columns              []string // The lists that name methods.
		Credit               bool
	}{Joined: j, Headline: j.Headline(), Date: j.Made.Format("2 January 2006"), Tool: "Quantum Check " + build, Credit: credit}
	kinds := map[string]string{Weak: "weak", Quantum: "quantum", New: "new", "": "unknown"}
	for _, source := range j.Sources {
		if len(source.Methods) != 0 {
			page.Columns = append(page.Columns, source.Name)
		}
	}
	for _, group := range groupTitles {
		one := pageGroup{Title: group.title, Text: group.text, Kind: kinds[group.risk]}
		for _, row := range j.Rows {
			if row.Risk != group.risk {
				continue
			}
			line := pageRow{Name: row.Name, Sizes: strings.Join(row.Sizes, ", "), Where: row.Where(), Cells: make([]string, len(page.Columns))}
			for i, name := range page.Columns {
				for _, cell := range row.In {
					if cell.Source == name {
						line.Cells[i] = cell.amount()
					}
				}
			}
			one.Rows = append(one.Rows, line)
		}
		if len(one.Rows) != 0 {
			page.Groups = append(page.Groups, one)
		}
	}
	for _, source := range j.Sources {
		if len(source.Ask) != 0 {
			page.Asks = append(page.Asks, source)
		}
		for _, one := range source.Certificates {
			until := "No end date in the list"
			if day := timeOf(one.NotAfter); !day.IsZero() {
				until = day.UTC().Format("2006-01-02")
			}
			page.Dates = append(page.Dates, pageDate{until, one.Name, source.Name})
		}
	}
	if len(page.Columns) > mostColumns {
		page.Columns = nil
	}
	slices.SortStableFunc(page.Dates, func(a, b pageDate) int { return strings.Compare(a.Until, b.Until) })
	var out bytes.Buffer
	err := pageTemplate.Execute(&out, page)
	return out.Bytes(), err
}
