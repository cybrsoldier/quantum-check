// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/report"
)

// The files of an audit pack.
const (
	auditReport    = "report.html"
	auditTable     = "findings.csv"
	auditResult    = "result.json"
	auditInventory = "inventory.cdx.json"
	auditSums      = "checksums.txt"
)

var auditFiles = []string{auditReport, auditTable, auditResult, auditInventory, auditSums}

// freePack says before a check, which can take long, that the pack cannot be
// saved there. No file is ever replaced.
func freePack(folder string, others ...string) error {
	if folder == "" {
		return nil
	}
	if info, err := os.Stat(folder); err == nil && !info.IsDir() {
		return errors.New("--audit-pack needs the name of a folder, and there is a file with this name")
	}
	for _, other := range others {
		if other != "" && filepath.Clean(filepath.Dir(other)) == filepath.Clean(folder) && slices.Contains(auditFiles, filepath.Base(other)) {
			return errors.New("another option saves a file with the name " + filepath.Base(other) + " in the folder for --audit-pack; the pack has this file already")
		}
	}
	for _, name := range auditFiles {
		if _, err := os.Lstat(filepath.Join(folder, name)); err == nil {
			return errors.New("the folder for --audit-pack has a file " + name + " already; choose a new folder, so that the earlier pack stays as it is")
		}
	}
	return nil
}

// saveAuditPack writes the audit report and the evidence behind it. When the
// inventory cannot be made, the pack is saved without it and says so.
func (o *summaryOutput) saveAuditPack(run *engine.Run, publisher *cbom.Publisher, stderr io.Writer) error {
	if o.auditFolder == "" {
		return nil
	}
	files := []report.PackFile{
		{Name: auditReport, Holds: "This report."},
		{Name: auditTable, Holds: "Each entry with its place, reason and the finding (F1 and on) that it belongs to. It opens in a spreadsheet."},
		{Name: auditResult, Holds: "The whole result for other tools, with the settings and limits of the check. A later check can be compared with it."},
	}
	fields := ""
	inventory, err := cbom.Build(run)
	if err != nil {
		fmt.Fprintln(stderr, "The inventory file could not be made, so the audit pack is without it.")
		fields = "The inventory file could not be made in this run."
	} else {
		files = append(files, report.PackFile{Name: auditInventory, Holds: "The inventory (CBOM) in the open format CycloneDX 1.7."})
		if count, err := cbom.CountFields(inventory); err == nil {
			count.NamesLeftOut = false // The line for it names an option of the command.
			fields = count.Line()
		}
	}
	files = append(files, report.PackFile{Name: auditSums, Holds: "SHA-256 checksums of the other files. Check them with: shasum -a 256 -c " + auditSums})

	page, err := report.Audit(run, !o.noCredit, fields, files)
	if err != nil {
		return err
	}
	table, err := report.FindingsCSV(run)
	if err != nil {
		return err
	}
	var result bytes.Buffer
	if err := report.Write(&result, run, "json"); err != nil {
		return err
	}
	if err := os.MkdirAll(o.auditFolder, 0o755); err != nil {
		return err
	}
	var sums strings.Builder
	var saved []string
	save := func(name string, content io.Reader) error {
		path := filepath.Join(o.auditFolder, name)
		err := publisher.Save(path, content)
		if err == nil {
			saved = append(saved, path)
			return nil
		}
		for _, path := range saved { // Half a pack looks like a whole one.
			_ = os.Remove(path)
		}
		return err
	}
	for _, file := range []struct {
		name string
		data []byte
	}{{auditReport, page}, {auditTable, table}, {auditResult, result.Bytes()}, {auditInventory, inventory}} {
		if file.data == nil {
			continue
		}
		if err := save(file.name, bytes.NewReader(file.data)); err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(file.data), file.name)
	}
	return save(auditSums, strings.NewReader(sums.String()))
}
