package registry

import (
	"context"
	"encoding/json/v2"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/integrate"
)

var ecrRegistry = regexp.MustCompile(`^([0-9]{12})\.dkr\.ecr\.([a-z]{2}-[a-z0-9-]+-[0-9]+)\.amazonaws\.com$`)

type ecrListing struct {
	Host      string    `json:"host"`
	Registry  string    `json:"registry"`
	API       string    `json:"catalog_api"`
	AccessKey string    `json:"access_key_id"`
	Secret    string    `json:"secret_access_key"`
	Token     string    `json:"session_token"`
	Expires   time.Time `json:"expires"`
}

func (r *receiver) ecrCatalog(ctx context.Context, raw []byte) ([]string, string) {
	c := r.policy
	var login ecrListing
	m := ecrRegistry.FindStringSubmatch(c.Host)
	if len(m) == 0 || json.Unmarshal(raw, &login, json.RejectUnknownMembers(true)) != nil || login.Host != c.CatalogHost ||
		login.Registry != c.Host || login.API != "ecr" || !time.Now().Before(login.Expires) || login.Expires.After(time.Now().Add(12*time.Hour)) ||
		!tokenValue.MatchString(login.AccessKey) || !tokenValue.MatchString(login.Token) || !tokenValue.MatchString(login.Secret) {
		return nil, "configuration_error"
	}
	cred := integrate.AWSCredentials{AccessKeyID: login.AccessKey, SecretAccessKey: login.Secret, SessionToken: login.Token}
	names := []string{}
	seen, cursors := map[string]bool{}, map[string]bool{}
	cursor := ""
	for range 32 {
		req, err := integrate.ECRCatalogRequest(ctx, c.Host, c.CatalogHost, c.Page, cursor, cred)
		if err != nil {
			return nil, "configuration_error"
		}
		// One signed request with no automatic redirect or retry of a consumed body.
		if !r.reserve(ctx) || !time.Now().Before(login.Expires) {
			return nil, incomplete
		}
		res, err := r.client.Do(req)
		if err != nil {
			return nil, "unavailable"
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
		_ = res.Body.Close()
		if res.StatusCode == 401 {
			return nil, "authentication_failed"
		}
		if res.StatusCode == 403 {
			return nil, "forbidden"
		}
		if err != nil || len(data) > 1<<20 || res.Header.Get("Content-Encoding") != "" || res.StatusCode != 200 || !time.Now().Before(login.Expires) {
			return nil, incomplete
		}
		var d struct {
			Repos []struct {
				Registry string `json:"registryId"`
				Name     string `json:"repositoryName"`
				URI      string `json:"repositoryUri"`
			} `json:"repositories"`
			Next string `json:"nextToken"`
		}
		if json.Unmarshal(data, &d) != nil || d.Repos == nil || len(d.Repos) > c.Page {
			return nil, incomplete
		}
		for _, item := range d.Repos {
			if item.Registry != m[1] || item.URI != c.Host+"/"+item.Name || !repoValid(c.Host, item.Name) || seen[item.Name] {
				return nil, incomplete
			}
			seen[item.Name] = true
			for _, prefix := range c.Repositories {
				if item.Name == prefix || strings.HasPrefix(item.Name, prefix+"/") {
					if len(names) >= 256 {
						return nil, incomplete
					}
					names = append(names, item.Name)
					break
				}
			}
		}
		if d.Next == "" {
			return names, ""
		}
		if len(d.Repos) == 0 || len(d.Next) > 2048 || cursors[d.Next] {
			return nil, incomplete
		}
		cursor = d.Next
		cursors[cursor] = true
	}
	return nil, incomplete
}
