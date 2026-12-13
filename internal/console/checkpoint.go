package console

import "encoding/json/v2"

// Checkpoint binds a prefix of the canonical ledger to its tenant and exact
// snapshot. Administrators retain it outside the writable state directory.
type Checkpoint struct {
	Events int    `json:"events"`
	SHA256 string `json:"sha256"`
}

func (ws *workspace) checkpoint(n int) (Checkpoint, error) {
	if n < 1 || n > len(ws.events) {
		return Checkpoint{}, errStore
	}
	data, err := json.Marshal(ledger{"krino.review-log/v1", ws.id, ws.portfolio.Digest, ws.events[:n]})
	if err != nil {
		return Checkpoint{}, errStore
	}
	return Checkpoint{n, hashHex(data)}, nil
}

func (ws *workspace) matches(want *Checkpoint) bool {
	if want == nil {
		return true
	}
	have, err := ws.checkpoint(want.Events)
	return err == nil && have == *want
}

// ExportCheckpoint runs only while the server is stopped. Existing anchors
// must verify before the operator can calculate a later one.
func ExportCheckpoint(path, id string) (string, error) {
	c, err := readConfig(path)
	if err != nil {
		return "", err
	}
	lock, err := lockState(c.State)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	server, err := configure(c)
	if err != nil {
		return "", err
	}
	return exportPrefix(server.Handler.(*service), id)
}

// ExportDatabaseCheckpoint verifies the configured prior prefix and all
// transitions using the same trusted identity and assessment as the console.
func ExportDatabaseCheckpoint(path string, backend ReviewBackend) (string, error) {
	c, err := readConfig(path)
	if err != nil {
		return "", err
	}
	server, err := configureBackend(c, backend)
	if err != nil {
		return "", err
	}
	return exportPrefix(server.Handler.(*service), c.Tenants[0].ID)
}

func exportPrefix(s *service, id string) (string, error) {
	for _, user := range s.users {
		ws := user.ws
		if ws.id != id {
			continue
		}
		cp, err := ws.checkpoint(len(ws.events))
		if err != nil {
			return "", err
		}
		raw, err := json.Marshal(cp)
		return string(raw), err
	}
	return "", errConfig
}
