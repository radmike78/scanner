package match

import "testing"

func TestDebianVersionOrdering(t *testing.T) {
	// Each pair is older, newer. The last few are the ones that matter in
	// practice: a Debian security update (+deb12u1) must outrank a binary
	// rebuild (+b1), and a tilde must sort below everything including nothing.
	cases := [][2]string{
		{"1.0", "1.1"},
		{"1.9", "1.10"},
		{"1.0-1", "1.0-2"},
		{"1:1.0", "2:0.9"},
		{"1.0~rc1", "1.0"},
		{"1.0~beta1", "1.0~rc1"},
		{"2.38.1-5+b1", "2.38.1-5+deb12u1"},
		{"3.0.11-1~deb12u2", "3.0.14-1~deb12u1"},
		{"1.34+dfsg-1.2+deb12u1", "1.34+dfsg-1.2+deb12u2"},
		{"9.1-1", "9.4-1"},
		{"1.0-1", "1.0-1.1"},
	}
	for _, c := range cases {
		if got := Compare("deb", c[0], c[1]); got != -1 {
			t.Errorf("Compare(deb, %q, %q) = %d, want -1", c[0], c[1], got)
		}
		if got := Compare("deb", c[1], c[0]); got != 1 {
			t.Errorf("Compare(deb, %q, %q) = %d, want 1", c[1], c[0], got)
		}
	}
	for _, v := range []string{"1.0", "1:2.3-4", "1.0~rc1", "2.38.1-5+deb12u3"} {
		if got := Compare("deb", v, v); got != 0 {
			t.Errorf("Compare(deb, %q, %q) = %d, want 0", v, v, got)
		}
	}
	// Leading zeros are not significant in Debian ordering.
	if got := Compare("deb", "1.007", "1.7"); got != 0 {
		t.Errorf("Compare(deb, 1.007, 1.7) = %d, want 0", got)
	}
}

func TestAlpineVersionOrdering(t *testing.T) {
	cases := [][2]string{
		{"1.0", "1.1"},
		{"1.2.3", "1.2.10"},
		{"1.0-r0", "1.0-r1"},
		{"1.0_alpha1", "1.0_beta1"},
		{"1.0_beta1", "1.0_rc1"},
		{"1.0_rc1", "1.0"}, // a pre-release is older than the release
		{"1.0", "1.0_p1"},  // a patch level is newer than the release
		{"1.0_alpha1", "1.0_alpha2"},
		{"3.1.4-r5", "3.1.4-r6"},
		{"1.0", "1.0a"},
	}
	for _, c := range cases {
		if got := Compare("apk", c[0], c[1]); got != -1 {
			t.Errorf("Compare(apk, %q, %q) = %d, want -1", c[0], c[1], got)
		}
		if got := Compare("apk", c[1], c[0]); got != 1 {
			t.Errorf("Compare(apk, %q, %q) = %d, want 1", c[1], c[0], got)
		}
	}
	if got := Compare("apk", "1.2.3-r4", "1.2.3-r4"); got != 0 {
		t.Errorf("equal apk versions compared %d", got)
	}
}

func TestGenericVersionOrdering(t *testing.T) {
	cases := [][2]string{
		{"1.0.0", "1.0.1"},
		{"1.9.0", "1.10.0"},
		{"2.0.0-rc1", "2.0.0"},
		{"1.0.0-alpha", "1.0.0-beta"},
		{"2.19.1", "2.20.0"},
		{"2.14.1", "2.17.1"},
		{"1.0.0b1", "1.0.0"},
	}
	for _, c := range cases {
		if got := Compare("npm", c[0], c[1]); got != -1 {
			t.Errorf("Compare(npm, %q, %q) = %d, want -1", c[0], c[1], got)
		}
	}
	if got := Compare("npm", "v1.2.3", "1.2.3"); got != 0 {
		t.Errorf("a leading v changed the comparison: %d", got)
	}
}

func TestCVSS31ScoresMatchThePublishedExamples(t *testing.T) {
	cases := map[string]float64{
		// Log4Shell.
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		// A network attack with high confidentiality and integrity impact.
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N": 9.1,
		// Local, low privileges, integrity only, scope changed — the
		// CVE-2016-2781 vector, which NVD scores 6.5.
		"CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:C/C:N/I:H/A:N": 6.5,
		// Local privilege escalation, full impact.
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		// Nothing affected scores zero.
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	}
	for vector, want := range cases {
		got, ok := CVSS31BaseScore(vector)
		if !ok {
			t.Fatalf("%s: could not be scored", vector)
		}
		if got != want {
			t.Errorf("%s = %.1f, want %.1f", vector, got, want)
		}
	}
}

func TestMalformedVectorsAreRejectedRatherThanGuessed(t *testing.T) {
	for _, v := range []string{"", "not a vector", "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"} {
		if _, ok := CVSS31BaseScore(v); ok {
			t.Errorf("%q was scored; an unparseable vector must not produce a number", v)
		}
	}
}
