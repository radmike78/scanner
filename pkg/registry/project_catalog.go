package registry

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Only the exact, public-cloud Azure login server is supported here.
// A registry may have a generated DNS label suffix. Private Link still
// uses the login server through administrator-controlled DNS.
var acrLoginServer = regexp.MustCompile(`^[a-z0-9]{5,50}(-[a-z0-9]+)?[.]azurecr[.]io$`)

// The private listing login and the connection each pin the same authority.
// A listing may only nominate names. All tag, manifest and blob requests go
// through the original registry policy and its separate metadata reader.
func (c Connection) catalogOrigin() string {
	if c.CatalogHost != "" {
		return c.CatalogHost
	}
	return c.Host
}

func (c Connection) validProvider() bool {
	switch c.CatalogAPI {
	case "harbor", "quay":
		return c.CatalogHost == "" && c.CatalogProject == ""
	case "acr":
		return c.CatalogHost == "" && c.CatalogProject == "" && acrLoginServer.MatchString(c.Host) &&
			len(c.Host) <= 63+len(".azurecr.io")
	case "ecr":
		m := ecrRegistry.FindStringSubmatch(c.Host)
		return len(m) > 0 && !strings.HasPrefix(m[2], "us-gov-") && c.CatalogHost == "api.ecr."+m[2]+".amazonaws.com" && c.CatalogProject == ""
	case "dockerhub":
		return c.CatalogHost == "hub.docker.com" && c.Host == "registry-1.docker.io" && c.CatalogProject == ""
	case "gar":
		location, ok := strings.CutSuffix(c.Host, "-docker.pkg.dev")
		return c.CatalogHost == "artifactregistry.googleapis.com" && ok && catalogNamespace.MatchString(location) && c.CatalogProject == ""
	case "artifactory", "nexus":
		h := c.catalogOrigin()
		if len(h) > 253 || strings.ContainsAny(h, "/?#@%\\") || h != strings.ToLower(h) || !catalogNamespace.MatchString(c.CatalogProject) {
			return false
		}
		_, err := credentialScope("https://" + h)
		return err == nil
	}
	return false
}

func (c Connection) validNamespace(repo string) bool {
	switch c.CatalogAPI {
	case "", "nexus", "artifactory", "ecr", "acr":
		return true // exact names or approved subtrees, already validated as repositories
	case "gar":
		project, repository, ok := strings.Cut(repo, "/")
		return ok && catalogNamespace.MatchString(project) && catalogNamespace.MatchString(repository)
	default:
		return catalogNamespace.MatchString(repo)
	}
}

func (r *receiver) hubPage(ctx context.Context, namespace string, page int, total *int) ([]string, string, string) {
	size := r.policy.Page
	path := fmt.Sprintf("/v2/namespaces/%s/repositories?page=%d&page_size=%d", namespace, page, size)
	b, _, state := r.get(ctx, path)
	if state != "" {
		return nil, "", state
	}
	var d struct {
		Count   *int   `json:"count"`
		Next    string `json:"next"`
		Results []struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"results"`
	}
	if json.Unmarshal(b, &d) != nil || d.Count == nil || *d.Count < 0 || *d.Count > 256 || *total >= 0 && *total != *d.Count || d.Results == nil || len(d.Results) > size {
		return nil, "", incomplete
	}
	*total = *d.Count
	consumed := (page-1)*size + len(d.Results)
	if consumed > *total || (consumed < *total) != (d.Next != "") || d.Next != "" && len(d.Results) != size {
		return nil, "", incomplete
	}
	names := make([]string, 0, len(d.Results))
	for _, x := range d.Results {
		if x.Namespace != namespace || strings.Contains(x.Name, "/") {
			return nil, "", incomplete
		}
		names = append(names, namespace+"/"+x.Name)
	}
	// Never use a response URL, even as a base. Only arithmetic on our own page.
	if d.Next != "" {
		return names, strconv.Itoa(page + 1), ""
	}
	return names, "", ""
}

// Bound both tag-level entries and distinct Docker repositories. Listing a
// Nexus component or GAR image does not establish its current tag bindings.
func (r *receiver) projectRepositories(ctx context.Context, c Connection) ([]string, string) {
	names := []string{}
	seen := map[string]bool{}
	entries := map[string]bool{}
	entryLimit := 4096 // A component or image API may return many entries per repository.
	if c.CatalogAPI == "acr" {
		entryLimit = 256 // The ACR catalog lists each repository once, including filtered names.
	}
	projects := []string{c.CatalogProject}
	if c.CatalogAPI == "gar" {
		projects = c.Repositories
	}
	for _, project := range projects {
		cursor := ""
		visited := map[string]bool{}
		for page := 1; ; page++ {
			if page > 32 {
				return nil, incomplete
			}
			items, next, state := r.projectPage(ctx, c, project, cursor)
			if state != "" {
				return nil, state
			}
			for _, item := range items {
				if !repoValid(c.Host, item.repo) || entries[item.key] || len(entries) >= entryLimit {
					return nil, incomplete
				}
				entries[item.key] = true
				if seen[item.repo] {
					continue
				}
				for _, allowed := range c.Repositories {
					if item.repo == allowed || strings.HasPrefix(item.repo, allowed+"/") {
						if len(names) >= 256 {
							return nil, incomplete
						}
						names = append(names, item.repo)
						seen[item.repo] = true
						break
					}
				}
			}
			if next == "" {
				break
			}
			if len(next) > 2048 || len(items) == 0 || visited[next] {
				return nil, incomplete
			}
			visited[next] = true
			cursor = next
		}
	}
	return names, ""
}

type listing struct{ repo, key string }

func (r *receiver) projectPage(ctx context.Context, c Connection, project, cursor string) ([]listing, string, string) {
	var path string
	switch c.CatalogAPI {
	case "nexus":
		q := url.Values{"repository": {project}}
		if cursor != "" {
			q.Set("continuationToken", cursor)
		}
		path = "/service/rest/v1/components?" + q.Encode()
	case "artifactory", "acr":
		q := url.Values{"n": {strconv.Itoa(c.Page)}}
		if cursor != "" {
			q.Set("last", cursor)
		}
		if c.CatalogAPI == "acr" {
			q.Set("api-version", "2021-07-01")
			path = "/acr/v1/_catalog?" + q.Encode()
		} else {
			path = "/artifactory/api/docker/" + project + "/v2/_catalog?" + q.Encode()
		}
	case "gar":
		owner, id, _ := strings.Cut(project, "/")
		q := url.Values{"pageSize": {strconv.Itoa(c.Page)}}
		if cursor != "" {
			q.Set("pageToken", cursor)
		}
		path = fmt.Sprintf("/v1/projects/%s/locations/%s/repositories/%s/dockerImages?%s", owner, strings.TrimSuffix(c.Host, "-docker.pkg.dev"), id, q.Encode())
	default:
		return nil, "", incomplete
	}
	b, h, state := r.get(ctx, path)
	if state != "" {
		return nil, "", state
	}
	var out []listing
	switch c.CatalogAPI {
	case "nexus":
		var d struct {
			Items []struct {
				Repository string `json:"repository"`
				Name       string `json:"name"`
				Version    string `json:"version"`
				Format     string `json:"format"`
			} `json:"items"`
			Next string `json:"continuationToken"`
		}
		if json.Unmarshal(b, &d) != nil || d.Items == nil || len(d.Items) > 256 {
			return nil, "", incomplete
		}
		for _, item := range d.Items {
			if item.Repository != project || item.Format != "docker" || !tagID.MatchString(item.Version) && !shaID.MatchString(item.Version) {
				return nil, "", incomplete
			}
			out = append(out, listing{item.Name, item.Name + "@" + item.Version})
		}
		return out, d.Next, ""
	case "artifactory", "acr":
		var d struct {
			Repositories []string `json:"repositories"`
		}
		if json.Unmarshal(b, &d) != nil || d.Repositories == nil || len(d.Repositories) > c.Page {
			return nil, "", incomplete
		}
		// Trust only names on registered pages, never a continuation URL.
		// Azure uses the last repository name as an exclusive ordered cursor.
		for _, name := range d.Repositories {
			if c.CatalogAPI == "acr" && name <= cursor {
				return nil, "", incomplete
			}
			cursor = name
			out = append(out, listing{name, name})
		}
		if len(out) == c.Page || h.Get("Link") != "" {
			if len(out) == 0 {
				return nil, "", incomplete
			}
			return out, out[len(out)-1].repo, ""
		}
		return out, "", ""
	default:
		var d struct {
			Images []struct {
				URI string `json:"uri"`
			} `json:"dockerImages"`
			Next string `json:"nextPageToken"`
		}
		if json.Unmarshal(b, &d) != nil || d.Images == nil || len(d.Images) > c.Page {
			return nil, "", incomplete
		}
		for _, item := range d.Images {
			path, ok := strings.CutPrefix(item.URI, c.Host+"/")
			repo, digest, found := strings.Cut(path, "@")
			if !ok || !found || !shaID.MatchString(digest) || !strings.HasPrefix(repo, project+"/") {
				return nil, "", incomplete
			}
			out = append(out, listing{repo, item.URI})
		}
		return out, d.Next, ""
	}
}
