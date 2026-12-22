// Package access decides who may use Krino's console and what each of them
// may do in it.
//
// A person signs in with an account Krino keeps, or through the
// organisation's identity provider. Either way they end up with one role,
// and every request is checked against what that role may do. The checks
// are made by the server on each request; the page only hides what would be
// refused anyway.
package access

// Role is what a signed-in person is trusted to do.
type Role string

const (
	// Admin connects clusters and registries, scans, carries out fixes,
	// and decides who else may sign in.
	Admin Role = "admin"
	// User runs scans and reads reports. Nothing a user can do changes
	// anything outside Krino.
	User Role = "user"
	// Auditor reads reports and the record of who did what. An auditor
	// starts nothing.
	Auditor Role = "auditor"
)

// Roles lists every role, most trusted first.
var Roles = []Role{Admin, User, Auditor}

// Permission is one kind of thing the console can be asked to do.
type Permission string

const (
	ReadReports  Permission = "read_reports"  // open and download reports
	Scan         Permission = "scan"          // start and cancel scans
	Fix          Permission = "fix"           // carry out a fix
	Connect      Permission = "connect"       // add, check and remove clusters and registries
	ManagePeople Permission = "manage_people" // add people, change roles, reset passwords
	ReadActivity Permission = "read_activity" // read the record of who did what
)

// Doing says what holding the permission lets someone do, to finish the
// sentence "tried to ...".
func (p Permission) Doing() string {
	switch p {
	case ReadReports:
		return "read a report"
	case Scan:
		return "start or cancel a scan"
	case Fix:
		return "carry out a fix"
	case Connect:
		return "see or change connections"
	case ManagePeople:
		return "see or change who can sign in"
	case ReadActivity:
		return "read the record of who did what"
	}
	return "do something"
}

// Permissions lists every permission, in the order a page shows them.
var Permissions = []Permission{ReadReports, Scan, Fix, Connect, ManagePeople, ReadActivity}

// grants is the whole policy. A permission not listed for a role is refused.
var grants = map[Role]map[Permission]bool{
	Admin:   {ReadReports: true, Scan: true, Fix: true, Connect: true, ManagePeople: true, ReadActivity: true},
	User:    {ReadReports: true, Scan: true},
	Auditor: {ReadReports: true, ReadActivity: true},
}

// Can reports whether the role holds a permission. An unknown role holds
// none.
func (r Role) Can(p Permission) bool { return grants[r][p] }

// Valid reports whether r is one of Krino's roles.
func (r Role) Valid() bool { return grants[r] != nil }

// Label is the role as a page names it.
func (r Role) Label() string {
	switch r {
	case Admin:
		return "Administrator"
	case User:
		return "User"
	case Auditor:
		return "Auditor"
	}
	return "No role"
}

// Summary says in a sentence what the role is for.
func (r Role) Summary() string {
	switch r {
	case Admin:
		return "Connects clusters and registries, scans, carries out fixes, and manages who can sign in."
	case User:
		return "Runs scans and reads reports. Cannot carry out fixes or change connections."
	case Auditor:
		return "Reads reports and the record of who did what. Cannot start anything."
	}
	return ""
}

// Granted lists what a role may do.
func (r Role) Granted() []Permission {
	var out []Permission
	for _, p := range Permissions {
		if r.Can(p) {
			out = append(out, p)
		}
	}
	return out
}

func (r Role) rank() int {
	for i, x := range Roles {
		if x == r {
			return len(Roles) - i
		}
	}
	return 0
}

// Highest returns the most trusted of the roles given, or "" when none is
// valid. Someone in two mapped groups gets the role of the more trusted one.
func Highest(roles ...Role) Role {
	var best Role
	for _, r := range roles {
		if r.Valid() && r.rank() > best.rank() {
			best = r
		}
	}
	return best
}
