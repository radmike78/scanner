// Package access decides who may use Krino's console and what each of them
// may do in it.
//
// A person signs in with an account Krino keeps, or through the
// organisation's identity provider. Either way they end up with a set of
// permissions, and every request is checked against it. The checks are made
// by the server on each request; the page only hides what would be refused
// anyway.
//
// Permissions come from roles. Three roles are built in. An administrator
// can make more, each a chosen set of permissions, and can give one person
// extra permissions on top of their role.
package access

import (
	"sort"
	"strings"
)

// Permission is one kind of thing the console can be asked to do.
type Permission string

const (
	ReadReports     Permission = "read_reports"     // open reports
	DownloadReports Permission = "download_reports" // take reports and the list of scans away as files
	Scan            Permission = "scan"             // scan an image by name, and cancel their own scans
	ScanConnected   Permission = "scan_connected"   // scan a whole connected cluster or registry
	CancelScans     Permission = "cancel_scans"     // cancel a scan somebody else started
	AskModel        Permission = "ask_model"        // ask the connected AI model about a report
	Fix             Permission = "fix"              // carry out a fix
	AcceptRisks     Permission = "accept_risks"     // record that a vulnerability is accepted until a date, and end that early
	Connect         Permission = "connect"          // add, check and remove clusters and registries
	ManagePeople    Permission = "manage_people"    // add people and groups, set their roles, reset passwords
	ManageRoles     Permission = "manage_roles"     // make, change and remove roles
	ManageSettings  Permission = "manage_settings"  // set up identity providers and sign-in settings
	ReadActivity    Permission = "read_activity"    // read the record of who did what
)

// Permissions lists every permission, in the order a page shows them.
var Permissions = []Permission{ReadReports, DownloadReports, Scan, ScanConnected, CancelScans, AskModel, Fix, AcceptRisks, Connect, ManagePeople, ManageRoles, ManageSettings, ReadActivity}

// Valid reports whether p is one of Krino's permissions.
func (p Permission) Valid() bool {
	for _, x := range Permissions {
		if x == p {
			return true
		}
	}
	return false
}

// Label is the permission as a page names it.
func (p Permission) Label() string {
	switch p {
	case ReadReports:
		return "Open reports"
	case DownloadReports:
		return "Download reports"
	case Scan:
		return "Scan an image"
	case ScanConnected:
		return "Scan a connected cluster or registry"
	case CancelScans:
		return "Cancel other people's scans"
	case AskModel:
		return "Ask the AI model about a report"
	case Fix:
		return "Carry out fixes"
	case AcceptRisks:
		return "Accept risks"
	case Connect:
		return "Manage integrations"
	case ManagePeople:
		return "Manage people and groups"
	case ManageRoles:
		return "Manage roles"
	case ManageSettings:
		return "Manage identity providers and settings"
	case ReadActivity:
		return "Read the activity record"
	}
	return string(p)
}

// Doing says what holding the permission lets someone do, to finish the
// sentence "tried to ...".
func (p Permission) Doing() string {
	switch p {
	case ReadReports:
		return "open a report"
	case DownloadReports:
		return "download a report"
	case Scan:
		return "start or cancel a scan"
	case ScanConnected:
		return "scan a connected cluster or registry"
	case CancelScans:
		return "cancel somebody else's scan"
	case AskModel:
		return "ask the AI model"
	case Fix:
		return "carry out a fix"
	case AcceptRisks:
		return "accept a risk, or end an acceptance"
	case Connect:
		return "see or change connections"
	case ManagePeople:
		return "see or change who can sign in"
	case ManageRoles:
		return "change a role"
	case ManageSettings:
		return "change identity providers or settings"
	case ReadActivity:
		return "read the record of who did what"
	}
	return "do something"
}

// Changes reports whether the permission lets someone change something:
// an image, a connection, or what other people may do. A page marks these,
// so that giving one out is a deliberate act.
func (p Permission) Changes() bool {
	return p == Fix || p == AcceptRisks || p == Connect || p == ManagePeople || p == ManageRoles || p == ManageSettings
}

// Role names a set of permissions: one of the three built in, or one an
// administrator made.
type Role string

const (
	// Admin may do everything.
	Admin Role = "admin"
	// User runs scans and reads reports. Nothing a user can do changes
	// anything outside Krino.
	User Role = "user"
	// Auditor reads reports and the record of who did what. An auditor
	// starts nothing.
	Auditor Role = "auditor"
)

// Roles lists the built-in roles, most trusted first.
var Roles = []Role{Admin, User, Auditor}

// builtin is what the built-in roles allow. They cannot be changed.
var builtin = map[Role][]Permission{
	Admin:   Permissions,
	User:    {ReadReports, DownloadReports, Scan, ScanConnected, AskModel},
	Auditor: {ReadReports, DownloadReports, ReadActivity},
}

// BuiltIn reports whether r is one of the three roles Krino comes with.
func (r Role) BuiltIn() bool { return builtin[r] != nil }

// CustomRole is a role an administrator made.
type CustomRole struct {
	Name Role `json:"name"`
	// Label is the role as a page names it.
	Label       string       `json:"label"`
	Summary     string       `json:"summary,omitempty"`
	Permissions []Permission `json:"permissions"`
}

// RoleInfo describes a role, built in or made.
type RoleInfo struct {
	Name        Role         `json:"role"`
	Label       string       `json:"label"`
	Summary     string       `json:"summary"`
	BuiltIn     bool         `json:"built_in"`
	Permissions []Permission `json:"can"`
}

func builtinInfo(r Role) RoleInfo {
	info := RoleInfo{Name: r, BuiltIn: true, Permissions: builtin[r]}
	switch r {
	case Admin:
		info.Label, info.Summary = "Administrator", "Connects clusters and registries, scans, carries out fixes, and manages who can sign in."
	case User:
		info.Label, info.Summary = "User", "Runs scans and reads reports. Cannot carry out fixes or change connections."
	case Auditor:
		info.Label, info.Summary = "Auditor", "Reads reports and the record of who did what. Cannot start anything."
	}
	return info
}

// Allowed is what one person may do, worked out from their roles and any
// extra permissions they were given.
type Allowed map[Permission]bool

// List returns the permissions held, in the order a page shows them.
func (a Allowed) List() []Permission {
	var out []Permission
	for _, p := range Permissions {
		if a[p] {
			out = append(out, p)
		}
	}
	return out
}

// Covers reports whether a holds everything in other. Nobody hands out, or
// takes charge of, more than they hold themselves.
func (a Allowed) Covers(other Allowed) bool {
	for p, held := range other {
		if held && !a[p] {
			return false
		}
	}
	return true
}

// cleanPermissions checks a list of permissions and puts it in order,
// without repeats.
func cleanPermissions(in []Permission) ([]Permission, bool) {
	set := Allowed{}
	for _, p := range in {
		if !p.Valid() {
			return nil, false
		}
		set[p] = true
	}
	return set.List(), true
}

// describe says in a few words what a person is: their roles, and that
// they hold more besides when they do.
func describe(labels []string, extra int) string {
	sort.Strings(labels)
	// Auditor and User; Administrator, Auditor and User.
	out := strings.Join(labels, " and ")
	if n := len(labels); n > 2 {
		out = strings.Join(labels[:n-1], ", ") + " and " + labels[n-1]
	}
	switch {
	case extra == 1:
		out += ", plus 1 more permission"
	case extra > 1:
		out += ", plus more permissions"
	}
	return out
}
