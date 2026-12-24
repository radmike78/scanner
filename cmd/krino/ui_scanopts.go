package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// scanOptions are the choices a scan can be given beyond what to scan.
// They are the ones krino assess takes on the command line, so that a
// scan started from the page can be the same scan.
type scanOptions struct {
	// Platform picks one build of an image made for several kinds of
	// machine, for example linux/arm64.
	Platform string `json:"platform,omitempty"`
	// Matters is how much what is scanned matters to the organisation
	// when nothing else says: low, medium or high.
	Matters string `json:"matters,omitempty"`
	// MaxImages stops a cluster or registry scan after this many images.
	MaxImages int `json:"max_images,omitempty"`
	// SkipNamespaces leaves out images that only run in these namespaces
	// of a cluster.
	SkipNamespaces []string `json:"skip_namespaces,omitempty"`
}

var (
	scanPlatform  = regexp.MustCompile(`^[a-z0-9]{1,16}/[a-z0-9]{1,16}(/[a-z0-9]{1,16})?$`)
	scanNamespace = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
)

const (
	scanMaxImages     = 5000
	scanMaxNamespaces = 50
)

// tidy checks the options against the kind of scan they are for, and
// drops the ones that kind has no use for. Nothing in them reaches the
// scan unless it has one of the few forms allowed here.
func (o *scanOptions) tidy(kind string) error {
	if o == nil {
		return nil
	}
	o.Platform, o.Matters = strings.TrimSpace(o.Platform), strings.ToLower(strings.TrimSpace(o.Matters))
	if o.Platform != "" && !scanPlatform.MatchString(o.Platform) {
		return errors.New("a platform looks like linux/amd64 or linux/arm64")
	}
	switch o.Matters {
	case "", "low", "medium", "high":
	default:
		return errors.New("how much it matters is low, medium or high")
	}
	if o.MaxImages < 0 || o.MaxImages > scanMaxImages {
		return fmt.Errorf("the most images to scan is a number from 1 to %d", scanMaxImages)
	}
	var keep []string
	seen := map[string]bool{}
	for _, ns := range o.SkipNamespaces {
		ns = strings.TrimSpace(ns)
		if ns == "" || seen[ns] {
			continue
		}
		if !scanNamespace.MatchString(ns) {
			return fmt.Errorf("%q is not the name of a namespace", ns)
		}
		seen[ns], keep = true, append(keep, ns)
	}
	if len(keep) > scanMaxNamespaces {
		return fmt.Errorf("at most %d namespaces can be left out", scanMaxNamespaces)
	}
	o.SkipNamespaces = keep
	switch kind {
	case "image":
		// One image: there is nothing to count and no namespace.
		o.MaxImages, o.SkipNamespaces = 0, nil
	case "registry":
		o.SkipNamespaces = nil
	case "cluster":
		// What runs in a cluster is the build that cluster runs.
		o.Platform = ""
	}
	return nil
}

// empty says whether nothing was chosen.
func (o *scanOptions) empty() bool {
	return o == nil || (o.Platform == "" && o.Matters == "" && o.MaxImages == 0 && len(o.SkipNamespaces) == 0)
}

// args are the options as krino assess takes them. They have been
// through tidy.
func (o *scanOptions) args() []string {
	if o.empty() {
		return nil
	}
	var args []string
	if o.Platform != "" {
		args = append(args, "--platform", o.Platform)
	}
	if o.Matters != "" {
		args = append(args, "--mission", o.Matters)
	}
	if o.MaxImages > 0 {
		args = append(args, "--max-images", strconv.Itoa(o.MaxImages))
	}
	for _, ns := range o.SkipNamespaces {
		args = append(args, "--skip-namespace", ns)
	}
	return args
}

// kept returns the options to keep with a scan, or nothing when none was
// chosen.
func (o *scanOptions) kept() *scanOptions {
	if o.empty() {
		return nil
	}
	c := *o
	c.SkipNamespaces = append([]string(nil), o.SkipNamespaces...)
	return &c
}
