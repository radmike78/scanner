package registry

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/radmike78/scanner/internal/privatefile"
)

var catalogNamespace = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func (c Connection) validCatalog() bool {
	if c.CatalogAPI == "" {
		return c.CatalogCredential == "" && c.CatalogHost == "" && c.CatalogProject == ""
	}
	return c.validProvider() && c.Catalog &&
		c.CatalogCredential != "" && c.CatalogCredential != c.Credential && c.CatalogCredential != c.PullSecret &&
		(c.Credential != "" || c.PullSecret != "")
}

// Use a separate, purpose-bound API credential for metadata listing. Nothing
// from the response can select the authority, credentials or API endpoint.
func (r *receiver) vendorRepositories(ctx context.Context) ([]string, string) {
	c := r.policy
	raw, err := privatefile.Read(c.CatalogCredential, 16384)
	if c.CatalogAPI == "ecr" && err == nil {
		return r.ecrCatalog(ctx, raw)
	}
	var auth credential
	if err != nil || json.Unmarshal(raw, &auth, json.RejectUnknownMembers(true)) != nil ||
		auth.Host != c.catalogOrigin() || auth.CatalogAPI != c.CatalogAPI || auth.TokenService != nil {
		return nil, "configuration_error"
	}
	if c.CatalogAPI == "harbor" || c.CatalogAPI == "nexus" || c.CatalogAPI == "artifactory" && auth.Token == "" {
		if auth.Username == "" || auth.Password == "" || auth.Token != "" || strings.ContainsAny(auth.Username, ":\r\n") {
			return nil, "configuration_error"
		}
	} else if !tokenValue.MatchString(auth.Token) || auth.Username != "" || auth.Password != "" {
		return nil, "configuration_error"
	}

	// Use a separate receiver with the original transport and shared rate
	// and request budgets. The listing login never enters the image reader.
	list := &receiver{policy: c, client: r.client, auth: auth, remaining: r.remaining, next: r.next}
	list.policy.Host = c.catalogOrigin()
	defer func() { r.remaining, r.next = list.remaining, list.next }()
	if c.CatalogAPI == "nexus" || c.CatalogAPI == "artifactory" || c.CatalogAPI == "gar" || c.CatalogAPI == "acr" {
		return list.projectRepositories(ctx, c)
	}
	var names []string
	seen := make(map[string]bool)
	for _, namespace := range c.Repositories {
		cursor := ""
		pages := make(map[string]bool)
		total := -1
		start := len(names)
		for page := 1; ; page++ {
			if page > 32 {
				return nil, incomplete
			}
			items, next, state := list.vendorPage(ctx, namespace, page, cursor, &total)
			if state != "" {
				return nil, state
			}
			for _, repo := range items {
				if len(names) >= 256 || !strings.HasPrefix(repo, namespace+"/") || !repoValid(c.Host, repo) || seen[repo] {
					return nil, incomplete
				}
				seen[repo] = true
				names = append(names, repo)
			}
			if next == "" {
				if total >= 0 && total != len(names)-start {
					return nil, incomplete
				}
				break
			}
			if len(items) == 0 || pages[next] {
				return nil, incomplete
			}
			pages[next] = true
			cursor = next
		}
	}
	return names, ""
}

// Harbor reports a page number and optional total. Quay supplies an opaque
// cursor. Neither can send us a URL to follow.
func (r *receiver) vendorPage(ctx context.Context, namespace string, page int, cursor string, total *int) ([]string, string, string) {
	if r.policy.CatalogAPI == "dockerhub" {
		return r.hubPage(ctx, namespace, page, total)
	}
	if r.policy.CatalogAPI == "quay" {
		query := url.Values{"namespace": {namespace}}
		if cursor != "" {
			query.Set("next_page", cursor)
		}
		raw, _, state := r.get(ctx, "/api/v1/repository?"+query.Encode())
		if state != "" {
			return nil, "", state
		}
		var response struct {
			Repositories []struct {
				Namespace string `json:"namespace"`
				Name      string `json:"name"`
			} `json:"repositories"`
			Next string `json:"next_page"`
		}
		if json.Unmarshal(raw, &response) != nil || response.Repositories == nil || len(response.Repositories) > 256 || len(response.Next) > 2048 {
			return nil, "", incomplete
		}
		names := make([]string, 0, len(response.Repositories))
		for _, repo := range response.Repositories {
			if repo.Namespace != namespace {
				return nil, "", incomplete
			}
			names = append(names, namespace+"/"+repo.Name)
		}
		return names, response.Next, ""
	}
	size := r.policy.Page
	path := fmt.Sprintf("/api/v2.0/projects/%s/repositories?page=%d&page_size=%d", namespace, page, size)
	raw, h, state := r.get(ctx, path)
	if state != "" {
		return nil, "", state
	}
	var response []struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(raw, &response) != nil || response == nil || len(response) > size {
		return nil, "", incomplete
	}
	names := make([]string, 0, len(response))
	for _, repo := range response {
		names = append(names, repo.Name)
	}
	if values := h.Values("X-Total-Count"); len(values) > 0 {
		count, err := strconv.Atoi(values[0])
		if len(values) != 1 || err != nil || count < 0 || count > 256 || *total >= 0 && *total != count {
			return nil, "", incomplete
		}
		*total = count
	}
	next := ""
	if *total >= 0 {
		consumed := (page-1)*size + len(names)
		if consumed > *total || consumed < *total && len(names) < size {
			return nil, "", incomplete
		}
		if consumed < *total {
			next = strconv.Itoa(page + 1)
		}
	} else if len(names) == size {
		next = strconv.Itoa(page + 1)
	}
	return names, next, ""
}
