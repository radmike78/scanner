package report

import (
	"archive/zip"
	"bufio"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"
)

const sheetNS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
const docRel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
const pkgRel = "http://schemas.openxmlformats.org/package/2006/relationships"

var excelEscape = regexp.MustCompile(`_(?:[xX][0-9a-fA-F]{4}_)`)

// Inline text cells prevent formula evaluation and preserve version numbers.
// No macros, links, formulas, shared-string table or externally resolved parts.
func (p *Portfolio) writeWorkbook(w io.Writer) error {
	z := zip.NewWriter(w)
	for _, part := range []struct{ name, data string }{
		{"[Content_Types].xml", `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>`},
		{"_rels/.rels", `<Relationships xmlns="` + pkgRel + `"><Relationship Id="r1" Type="` + docRel + `/officeDocument" Target="xl/workbook.xml"/></Relationships>`},
		{"xl/workbook.xml", `<workbook xmlns="` + sheetNS + `" xmlns:r="` + docRel + `"><sheets><sheet name="Overview" sheetId="1" r:id="r1"/><sheet name="Evidence" sheetId="2" r:id="r2"/></sheets></workbook>`},
		{"xl/_rels/workbook.xml.rels", `<Relationships xmlns="` + pkgRel + `"><Relationship Id="r1" Type="` + docRel + `/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="r2" Type="` + docRel + `/worksheet" Target="worksheets/sheet2.xml"/></Relationships>`},
	} {
		f, err := z.Create(part.name)
		if err != nil {
			return err
		}
		if _, err = io.WriteString(f, part.data); err != nil {
			return err
		}
	}
	n := strconv.Itoa
	t := p.Totals
	auth := "Unsigned"
	if p.Authentication != nil {
		auth = "Verified at export · full policy gaps " + n(p.Authentication.Gaps)
	}
	scope := p.Scope
	if scope == "" {
		scope = "All supplied applications"
	}
	summary := [][]string{
		{"Krino assessment", scope}, {"Captured (UTC)", p.Captured.UTC().Format(time.RFC3339Nano)}, {"Snapshot SHA-256", p.Digest}, {"Authentication", auth},
		{"Expected runs", n(len(p.Coverage))}, {"Incomplete runs", n(t.Gaps)}, {"Workloads", n(t.Assets)}, {"Distinct advisories", n(t.Advisories)}, {"Affected instances", n(t.Instances)}, {"Source observations", n(t.Observations)}, {"Disagreements", n(p.Overlap.Disagreements)}, {"Conflicting proposals", n(t.Conflicts)}, {"Counting", p.Counting},
	}
	if p.Practices != nil {
		for _, status := range []string{"pass", "fail", "warning", "not_applicable", "not_assessed", "insufficient_evidence", "assessment_error", "approved_exception", "manual_verification_required"} {
			summary = append(summary, []string{"Practices · " + status, n(p.Practices.Totals[status])})
		}
	}
	if err := worksheet(z, 1, func(write func([]string) error) error {
		for _, row := range summary {
			if err := write(row); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := worksheet(z, 2, p.writeRecords); err != nil {
		return err
	}
	return z.Close()
}

func worksheet(z *zip.Writer, number int, records func(func([]string) error) error) error {
	f, err := z.Create(fmt.Sprintf("xl/worksheets/sheet%d.xml", number))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	if _, err := w.WriteString(`<worksheet xmlns="` + sheetNS + `"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols><col min="1" max="1" width="30" customWidth="1"/><col min="2" max="2" width="74" customWidth="1"/><col min="3" max="60" width="24" customWidth="1"/></cols><sheetData>`); err != nil {
		return err
	}
	count := 0
	err = records(func(row []string) error {
		count++
		if _, err := w.WriteString("<row>"); err != nil {
			return err
		}
		for _, s := range row {
			if _, err := w.WriteString(`<c t="inlineStr"><is><t xml:space="preserve">`); err != nil {
				return err
			}
			s = excelEscape.ReplaceAllStringFunc(s, func(v string) string { return "_x005F_" + v[1:] })
			if err := xml.EscapeText(w, []byte(s)); err != nil {
				return err
			}
			if _, err := w.WriteString("</t></is></c>"); err != nil {
				return err
			}
		}
		_, err := w.WriteString("</row>")
		return err
	})
	if err != nil {
		return err
	}
	if _, err := w.WriteString("</sheetData>"); err != nil {
		return err
	}
	if number == 2 {
		if _, err := fmt.Fprintf(w, `<autoFilter ref="A1:BH%d"/>`, count); err != nil {
			return err
		}
	}
	if _, err := w.WriteString("</worksheet>"); err != nil {
		return err
	}
	return w.Flush()
}
