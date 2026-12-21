package report

// Compare the groups reported at startup. Only Strict plus a known primary
// group defines a closed set. Merge can inherit groups from the image.
func (s podStatusEntry) compareGroups(c, p manifestSecurity, add addManifestIssue) (string, error) {
	user := s.User.Linux
	primary := c.Group
	if primary == nil {
		primary = p.Group
	}
	expected := map[int64]bool{}
	for _, gid := range []*int64{primary, p.FSGroup} {
		if gid != nil {
			expected[*gid] = true
		}
	}
	for _, gid := range p.Groups {
		expected[gid] = true
	}
	valid := func(gid int64) bool { return gid >= 0 && gid <= 4294967294 }
	for gid := range expected {
		if !valid(gid) {
			return "", invalidManifest
		}
	}
	if user.GID != nil && !valid(*user.GID) {
		return "", invalidManifest
	}
	seen := map[int64]bool{}
	if user.GID != nil {
		seen[*user.GID] = true
	}
	for _, gid := range user.Groups {
		if !valid(gid) {
			return "", invalidManifest
		}
		seen[gid] = true
	}
	const ref = "Kubernetes v1.33 · supplementalGroupsPolicy · NIST SP 800-53 Rev. 5 AC-6"
	if user.GID != nil && primary != nil && *user.GID != *primary {
		add("status-primary-group", "Container", "review", "Initial group differs from the requested group", "A different group can change access to files on shared volumes.", "Compare the admitted runAsGroup and the runtime group mapping before adjusting storage permissions.", "Confirm approved file access with the intended process identity after restart.", ref)
		return "different", nil
	}
	if primary == nil || user.GID == nil {
		return "unknown", nil
	}
	for gid := range seen {
		if !expected[gid] {
			add("status-extra-groups", "Container", "review", "Initial identity includes additional groups", "Image group membership can permit unintended access to mounted data. An additional group does not establish that files are accessible.", "Review image groups and volume permissions. Where supported, use supplementalGroupsPolicy Strict and explicitly list required groups.", "Verify node support and compare the restarted process groups with approved file access.", ref)
			return "additional groups", nil
		}
	}
	if user.Groups == nil || p.GroupPolicy != "Strict" {
		return "unknown", nil
	}
	if len(seen) != len(expected) {
		add("status-missing-groups", "Container", "review", "Requested group absent from status", "The process may be unable to access required files.", "Check group support and the admitted group list before changing file ownership.", "Confirm required access after restart and check storage permissions.", ref)
		return "different", nil
	}
	return "match", nil
}

// Omitted booleans are unknown. A regular read-only flag alone cannot
// establish that a nested mount is protected.
type statusMount struct {
	Name      string `json:"name"`
	Path      string `json:"mountPath"`
	ReadOnly  *bool  `json:"readOnly"`
	Recursive string `json:"recursiveReadOnly"`
}

func (s podStatusEntry) compareMounts(mounts []manifestMount, add addManifestIssue) (string, error) {
	if len(mounts) == 0 && len(s.Mounts) == 0 {
		return "unknown", nil
	}
	reported := map[string]statusMount{}
	for _, r := range s.Mounts {
		if r.Path == "" || r.Name == "" || reported[r.Path].Name != "" {
			return "", invalidManifest
		}
		reported[r.Path] = r
	}
	seen := map[string]bool{}
	unknown, different, weaker := false, false, false
	for _, m := range mounts {
		if m.Path == "" || m.Name == "" || seen[m.Path] {
			return "", invalidManifest
		}
		seen[m.Path] = true
		r, ok := reported[m.Path]
		delete(reported, m.Path)
		switch {
		case !ok:
			unknown = true
		case r.Name != m.Name:
			different = true
		case m.ReadOnly && r.ReadOnly != nil && !*r.ReadOnly:
			weaker = true
		case m.ReadOnly && (m.Recursive == "Enabled" || m.Recursive == "IfPossible") && r.Recursive == "Disabled":
			weaker = true
		case r.ReadOnly == nil:
			unknown = true
		case m.ReadOnly != *r.ReadOnly:
			different = true
		case m.Recursive != "" && m.Recursive != "Disabled" && r.Recursive != "Enabled":
			unknown = true
		}
	}
	const ref = "Kubernetes v1.33 · volumeMounts · NIST SP 800-53 Rev. 5 AC-6"
	if weaker {
		add("status-mount-protection", "Container", "high", "Read-only protection may be weaker than requested", "Status reports a writable mount or disabled recursive protection. If permissions also allow writes, shared files could change.", "Review storage drivers and nested mounts. Require supported read-only settings and separate writable caches.", "Inspect the effective mount options and nested mounts after restart. Verify required reads with disposable data.", ref)
		return "weaker", nil
	}
	if different || len(reported) > 0 {
		add("status-mount-difference", "Container", "review", "Reported mounts differ from the declaration", "An unexpected volume or access mode can change which files are available.", "Compare the admitted volumes and runtime mounts before removing or changing storage.", "Confirm the intended mounts and read permissions in a fresh observation.", ref)
		return "different", nil
	}
	if unknown {
		return "unknown", nil
	}
	return "reported flags match", nil
}
