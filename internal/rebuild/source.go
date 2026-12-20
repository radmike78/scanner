package rebuild

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"
)

var sourcePart = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,89}$")
var commit = regexp.MustCompile("^[a-f0-9]{40}$")
var errSource = errors.New("unsupported source archive")

// Sources reads only a selected source subset. Nothing is extracted onto
// disk. Dependency metadata is supplied exclusively by the approved job.
func Sources(raw []byte, tool, entry string) (map[string][]byte, []string, error) {
	if len(raw) < 1536 || len(raw) > 5<<20 || len(raw)%512 != 0 || !allZeros(raw[len(raw)-1024:]) {
		return nil, nil, errSource
	}
	files := map[string][]byte{}
	seen := map[string]bool{}
	stream := bytes.NewReader(raw)
	tr := tar.NewReader(stream)
	total := 0
	for i := 0; i < 1024; i++ {
		before := stream.Len()
		h, err := tr.Next()
		if err == io.EOF {
			if before < 1024 || !allZeros(raw[len(raw)-stream.Len():]) || len(files) == 0 {
				return nil, nil, errSource
			}
			switch tool {
			case "npm", "pnpm", "yarn", "pip":
				if len(files[entry]) == 0 {
					return nil, nil, errSource
				}
				binary := "/usr/local/bin/python3"
				if tool != "pip" {
					binary = "/usr/local/bin/node"
				}
				return files, []string{binary, entry}, nil
			case "Maven", "Gradle":
				if !javaMain.MatchString(entry) {
					return nil, nil, errSource
				}
				return files, []string{"/usr/bin/java", "-jar", "application.jar"}, nil
			}
			return nil, nil, errSource
		}
		if err != nil {
			return nil, nil, errSource
		}
		if h.Typeflag == tar.TypeXGlobalHeader && i == 0 && len(h.PAXRecords) == 1 && commit.MatchString(h.PAXRecords["comment"]) {
			continue
		}
		n := h.Name
		if h.Typeflag == tar.TypeDir {
			n = strings.TrimSuffix(n, "/")
		}
		if h.Linkname != "" || len(h.PAXRecords) != 0 || len(n) > 180 || !fs.ValidPath(n) || seen[n] || h.Mode&07000 != 0 {
			return nil, nil, errSource
		}
		seen[n] = true
		for _, part := range strings.Split(n, "/") {
			if !sourcePart.MatchString(part) || part == "node_modules" || part == "__pycache__" {
				return nil, nil, errSource
			}
		}
		if h.Typeflag == tar.TypeDir && h.Size == 0 {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > 1<<20 || len(files) >= 512 {
			return nil, nil, errSource
		}
		switch path.Ext(n) {
		case ".py":
			if tool != "pip" {
				return nil, nil, errSource
			}
		case ".js", ".mjs", ".cjs":
			if tool != "npm" && tool != "pnpm" && tool != "yarn" {
				return nil, nil, errSource
			}
		case ".java":
			if tool != "Maven" && tool != "Gradle" {
				return nil, nil, errSource
			}
		default:
			return nil, nil, errSource
		}
		total += int(h.Size)
		if total > 4<<20 {
			return nil, nil, errSource
		}
		data, err := io.ReadAll(io.LimitReader(tr, h.Size))
		if err != nil || int64(len(data)) != h.Size {
			return nil, nil, errSource
		}
		files[n] = data
	}
	return nil, nil, errSource
}

var javaMain = regexp.MustCompile("^[A-Za-z_][A-Za-z_0-9]*([.][A-Za-z_][A-Za-z_0-9]*)*$")

func allZeros(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
