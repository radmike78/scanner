package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func TestWorkbook(t *testing.T) {
	_, p := importSample(t)
	p.Findings[0].Evidence[0].Rationale = "=SUM(1,2) & <img> _x000D_"
	raw := export(t, p, "xlsx")
	if raw != export(t, p, "xlsx") {
		t.Fatal("unstable workbook")
	}
	z, err := zip.NewReader(strings.NewReader(raw), int64(len(raw)))
	if err != nil || len(z.File) != 6 {
		t.Fatal("bad workbook", err)
	}
	for _, file := range z.File {
		r, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("TargetMode")) {
			t.Fatal("external target")
		}
		d := xml.NewDecoder(bytes.NewReader(data))
		rows := 0
		for {
			tok, err := d.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if start, ok := tok.(xml.StartElement); ok {
				switch start.Name.Local {
				case "f", "hyperlink", "externalLink":
					t.Fatal("active content")
				case "row":
					rows++
				case "c":
					if len(start.Attr) != 1 || start.Attr[0].Value != "inlineStr" {
						t.Fatal("executable value")
					}
				}
			}
		}
		if file.Name == "xl/worksheets/sheet2.xml" {
			// The 17 existing rows plus five configuration checks for each container.
			if rows != 27 || bytes.Count(data, []byte(">practice<")) != 10 {
				t.Fatal("record loss", rows)
			}
			for _, token := range []string{"=SUM(1,2) &amp; &lt;img&gt; _x005F_x000D_", "source_sha256", "GHSA-DEMO", "timed_out", "missing", "unavailable"} {
				if !strings.Contains(string(data), token) {
					t.Fatal("missing evidence", token)
				}
			}
		}
	}
	if p.Write(failedWriter{}, "xlsx") == nil {
		t.Fatal("ignored write failure")
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, io.ErrShortWrite }

func TestWorkbookWriteFailure(t *testing.T) {
	_, p := importSample(t)
	if err := p.writeWorkbook(fullDisk{}); err == nil {
		t.Fatal("failed export accepted")
	}
}
