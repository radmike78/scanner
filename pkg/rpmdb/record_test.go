package rpmdb

import "testing"

func TestRecordBounds(t *testing.T) {
	for _, rec := range [][]byte{
		{10, 255, 255, 255, 255, 255, 255, 255, 255, 255},
		{10, 255, 255, 255, 255, 255, 255, 255, 255, 254},
		{2, 6, 1}, {2, 14}, {0x80, 1}, {2, 0x80},
		append([]byte{0x82, 0x80, 0x03}, make([]byte, 32768)...),
	} {
		if _, err := recordColumns(rec); err == nil {
			t.Fatal("invalid record accepted")
		}
	}
	cols, err := recordColumns([]byte{5, 1, 14, 15, 5, 255, 1, 'a', 0, 0, 0, 0, 0, 3})
	if err != nil || len(cols) != 4 || cols[0].int != -1 || cols[1].raw[0] != 1 || cols[2].text() != "a" || cols[3].int != 3 {
		t.Fatal("bad valid record", err)
	}
}

func FuzzRecordColumns(f *testing.F) {
	f.Add([]byte{3, 1, 14, 5, 1})
	f.Add([]byte{10, 255, 255, 255, 255, 255, 255, 255, 255, 255})
	f.Fuzz(func(t *testing.T, b []byte) {
		cols, err := recordColumns(b)
		if err == nil && len(cols) > 32767 {
			t.Fatal("impossible column count")
		}
	})
}

func TestSQLiteSignedBoundary(t *testing.T) {
	for v, want := range map[uint64]int64{0: 0, 1<<63 - 1: 1<<63 - 1, 1 << 63: -1 << 63, ^uint64(0): -1} {
		if signedRowID(v) != want {
			t.Fatal(v)
		}
	}
	db := sqliteDB{pageSize: 512, nPages: 100, data: make([]byte, 512)}
	if _, err := db.page(2); err == nil {
		t.Fatal("page past physical file")
	}
	if _, err := db.page(^uint32(0)); err == nil {
		t.Fatal("overflowing page")
	}
}
