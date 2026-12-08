package rpmdb

import (
	"encoding/binary"
	"os"
	"sort"
	"strings"
	"testing"
)

// hdr builds a header blob the way rpm stores one.
func hdr(name, ver, rel string, epoch *int32, pad int) []byte {
	type ent struct {
		tag, typ uint32
		val      []byte
	}
	str := func(s string) []byte { return append([]byte(s), 0) }
	es := []ent{{tagName, typeString, str(name)}, {tagVersion, typeString, str(ver)}, {tagRelease, typeString, str(rel)},
		{tagArch, typeString, str("x86_64")}, {tagSourceRPM, typeString, str(name + "-" + ver + "-" + rel + ".src.rpm")}}
	if epoch != nil {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(*epoch))
		es = append(es, ent{tagEpoch, typeInt32, b})
	}
	if pad > 0 {
		es = append(es, ent{1005, typeString, str(strings.Repeat("x", pad))})
	}
	var idx, data []byte
	for _, e := range es {
		if e.typ == typeInt32 {
			for len(data)%4 != 0 {
				data = append(data, 0)
			}
		}
		idx = binary.BigEndian.AppendUint32(idx, e.tag)
		idx = binary.BigEndian.AppendUint32(idx, e.typ)
		idx = binary.BigEndian.AppendUint32(idx, uint32(len(data)))
		idx = binary.BigEndian.AppendUint32(idx, 1)
		data = append(data, e.val...)
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(len(es)))
	out = binary.BigEndian.AppendUint32(out, uint32(len(data)))
	return append(append(out, idx...), data...)
}

func names(ps []Package) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.Name+"-"+p.EVR())
	}
	sort.Strings(s)
	return strings.Join(s, " ")
}

func TestSQLiteWAL(t *testing.T) {
	db, _ := os.ReadFile("testdata/wal/rpmdb.sqlite")
	wal, _ := os.ReadFile("testdata/wal/rpmdb.sqlite-wal")
	want := "bash-5.1.8-9.el9 glibc-2.34-100.el9 kernel-core-5.14.0-427.el9 openssl-libs-1:3.0.7-27.el9"

	// The last two packages exist only in the write-ahead log, and one of
	// them spans overflow pages.
	pkgs, _, err := Read(map[string][]byte{"rpmdb.sqlite": db, "rpmdb.sqlite-wal": wal})
	if err != nil || names(pkgs) != want {
		t.Fatalf("with log: %q, %v", names(pkgs), err)
	}
	pkgs, _, err = Read(map[string][]byte{"rpmdb.sqlite": db})
	if err != nil || names(pkgs) != "bash-5.1.8-9.el9 openssl-libs-1:3.0.7-27.el9" {
		t.Fatalf("database alone: %q, %v", names(pkgs), err)
	}
	// A corrupted final frame invalidates the last commit only, as SQLite
	// would read it.
	bad := append([]byte{}, wal...)
	bad[len(bad)-100] ^= 0xff
	pkgs, _, err = Read(map[string][]byte{"rpmdb.sqlite": db, "rpmdb.sqlite-wal": bad})
	if err != nil || names(pkgs) != "bash-5.1.8-9.el9 kernel-core-5.14.0-427.el9 openssl-libs-1:3.0.7-27.el9" {
		t.Fatalf("corrupt last frame: %q, %v", names(pkgs), err)
	}
}

// bdbFile builds a Berkeley DB hash file holding the blobs as off-page
// values, in the given byte order.
func bdbFile(order binary.ByteOrder, blobs [][]byte) []byte {
	const ps = 4096
	pages := [][]byte{make([]byte, ps), make([]byte, ps)} // meta, hash page
	meta := pages[0]
	order.PutUint32(meta[12:], bdbHashMagic)
	order.PutUint32(meta[20:], ps)
	meta[25] = 8
	hp := pages[1]
	hp[25] = bdbHash
	order.PutUint16(hp[20:], uint16(2*len(blobs)))
	itemOff := ps
	for i, b := range blobs {
		// key item (unused by the reader) and an off-page value item
		itemOff -= 12
		key := itemOff
		hp[key] = 1
		itemOff -= 12
		val := itemOff
		hp[val] = bdbItemOffPage
		order.PutUint16(hp[bdbPageHeader+4*i:], uint16(key))
		order.PutUint16(hp[bdbPageHeader+4*i+2:], uint16(val))
		first := uint32(len(pages))
		order.PutUint32(hp[val+4:], first)
		order.PutUint32(hp[val+8:], uint32(len(b)))
		for off := 0; off < len(b); off += ps - bdbPageHeader {
			op := make([]byte, ps)
			op[25] = bdbOverflow
			n := min(len(b)-off, ps-bdbPageHeader)
			order.PutUint16(op[22:], uint16(n))
			copy(op[bdbPageHeader:], b[off:off+n])
			if off+n < len(b) {
				order.PutUint32(op[16:], uint32(len(pages)+1))
			}
			pages = append(pages, op)
		}
	}
	var out []byte
	for _, p := range pages {
		out = append(out, p...)
	}
	return out
}

func ndbFile(blobs [][]byte) []byte {
	le := binary.LittleEndian
	out := make([]byte, ndbPageSize)
	le.PutUint32(out[0:], ndbMagic)
	le.PutUint32(out[12:], 1)
	for off := ndbHeaderSize; off < ndbPageSize; off += ndbSlotSize {
		le.PutUint32(out[off:], ndbSlotMagic)
	}
	for i, b := range blobs {
		blk := len(out) / ndbBlockSize
		blob := make([]byte, ndbBlobHead+len(b)+12)
		for len(blob)%ndbBlockSize != 0 {
			blob = append(blob, 0)
		}
		le.PutUint32(blob[0:], ndbBlobMagic)
		le.PutUint32(blob[4:], uint32(i+1))
		le.PutUint32(blob[12:], uint32(len(b)))
		copy(blob[ndbBlobHead:], b)
		slot := out[ndbHeaderSize+i*ndbSlotSize:]
		le.PutUint32(slot[4:], uint32(i+1))
		le.PutUint32(slot[8:], uint32(blk))
		le.PutUint32(slot[12:], uint32(len(blob)/ndbBlockSize))
		out = append(out, blob...)
	}
	return out
}

func TestBDBAndNDB(t *testing.T) {
	one := int32(1)
	blobs := [][]byte{hdr("bash", "4.4.20", "4.el8", nil, 0), hdr("openssl-libs", "1.1.1k", "12.el8", &one, 9000), hdr("gpg-pubkey", "1", "2", nil, 0)}
	want := "bash-4.4.20-4.el8 openssl-libs-1:1.1.1k-12.el8"
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		pkgs, f, err := Read(map[string][]byte{"Packages": bdbFile(order, blobs)})
		if err != nil || f != "bdb" || names(pkgs) != want {
			t.Fatalf("bdb %v: %q %v", order, names(pkgs), err)
		}
	}
	pkgs, f, err := Read(map[string][]byte{"Packages.db": ndbFile(blobs)})
	if err != nil || f != "ndb" || names(pkgs) != want {
		t.Fatalf("ndb: %q %v", names(pkgs), err)
	}
	// A loop in an overflow chain is an error, not a hang.
	loop := bdbFile(binary.LittleEndian, blobs[1:2])
	binary.LittleEndian.PutUint32(loop[3*4096+16:], 2)
	if _, _, err := Read(map[string][]byte{"Packages": loop}); err == nil {
		t.Fatal("overflow loop accepted")
	}
}

func TestSourceRPM(t *testing.T) {
	one := 1
	p := Package{Name: "openssl-libs", Epoch: &one, Version: "3.0.7", Release: "27.el9", SourceRPM: "openssl-3.0.7-27.el9.src.rpm"}
	if p.SourceName() != "openssl" || p.SourceEVR() != "1:3.0.7-27.el9" || p.EVR() != "1:3.0.7-27.el9" {
		t.Fatalf("%s %s %s", p.SourceName(), p.SourceEVR(), p.EVR())
	}
	if n, v, r := splitSourceRPM("python3-pip-21.2.3-8.el9.src.rpm"); n != "python3-pip" || v != "21.2.3" || r != "8.el9" {
		t.Fatal(n, v, r)
	}
}

func FuzzRead(f *testing.F) {
	db, _ := os.ReadFile("testdata/wal/rpmdb.sqlite")
	f.Add(db, byte(0))
	f.Add(bdbFile(binary.LittleEndian, [][]byte{hdr("a", "1", "1", nil, 5000)}), byte(1))
	f.Add(ndbFile([][]byte{hdr("a", "1", "1", nil, 0)}), byte(2))
	f.Fuzz(func(t *testing.T, data []byte, kind byte) {
		name := []string{"rpmdb.sqlite", "Packages", "Packages.db"}[int(kind)%3]
		Read(map[string][]byte{name: data})
	})
}
