package main

import (
	"bytes"
	"io"
	"testing"
)

func TestBoundedTrial(t *testing.T) {
	var b limited
	if _, e := io.Copy(&b, bytes.NewReader(make([]byte, 161<<10))); e == nil || b.data.Len() > 160<<10 {
		t.Fatal("output budget")
	}
	if _, e := run(t.Context(), "external"); e == nil {
		t.Fatal("unrecognized fixture")
	}
}
