package match

import "testing"

func TestMavenVersionsAreOrderedAsMavenOrdersThem(t *testing.T) {
	// Each list is in ascending order; equal versions share a line.
	for _, order := range [][][]string{
		{{"2.14.1"}, {"2.15.0"}, {"2.16.0"}, {"2.17.0", "2.17", "2.17.0.0"}, {"2.17.1"}, {"2.100.0"}},
		{{"1.0-alpha1", "1.0a1"}, {"1.0-beta2", "1.0b2"}, {"1.0-M3", "1.0-milestone-3"}, {"1.0-rc1", "1.0-CR1"}, {"1.0-SNAPSHOT"},
			{"1.0", "1.0.0", "1.0-GA", "1.0.Final", "1.0.RELEASE"}, {"1.0-sp1"}, {"1.0.1"}},
		{{"5.3.19.RELEASE"}, {"5.3.20", "5.3.20.RELEASE"}, {"5.3.21"}},
		{{"31.1-jre"}, {"32.0.0-android"}, {"32.0.0-jre"}, {"32.0.1-jre"}},
		{{"1.0-rc2"}, {"1.0-rc10"}},
		{{"9.0.9"}, {"9.0.10"}, {"9.0.100"}, {"10.0.0-M1"}, {"10.0.0"}},
		{{"2.0.0.Alpha3"}, {"2.0.0.Beta1"}, {"2.0.0.CR1"}, {"2.0.0.Final"}, {"2.0.1.Final"}},
	} {
		for i, group := range order {
			for _, v := range group {
				for _, same := range group {
					if c := Compare("java", v, same); c != 0 {
						t.Errorf("%s and %s should be equal, got %d", v, same, c)
					}
				}
				for _, later := range order[i+1:] {
					for _, w := range later {
						if Compare("java", v, w) != -1 || Compare("maven", w, v) != 1 {
							t.Errorf("%s should be older than %s", v, w)
						}
					}
				}
			}
		}
	}
}

func TestPythonVersionsFollowPEP440(t *testing.T) {
	for _, order := range [][][]string{
		{{"1.0.dev1"}, {"1.0a1", "1.0alpha1", "1.0.a1"}, {"1.0b2"}, {"1.0rc1", "1.0c1", "1.0-rc1"}, {"1.0", "1.0.0", "v1.0"}, {"1.0.post1", "1.0-1"}, {"1.0.1"}},
		// A build variant is the same version, not an older one.
		{{"2.0.1"}, {"2.1.0", "2.1.0+cu118", "2.1.0+cpu"}, {"2.1.1+cu121"}},
		{{"2023.11.17"}, {"2024.2.2"}},
		{{"1.9"}, {"1.10"}, {"1!0.5"}},
		{{"4.0.0rc2"}, {"4.0.0rc10"}, {"4.0.0"}},
	} {
		for i, group := range order {
			for _, v := range group {
				for _, same := range group {
					if c := Compare("python", v, same); c != 0 {
						t.Errorf("%s and %s should be equal, got %d", v, same, c)
					}
				}
				for _, later := range order[i+1:] {
					for _, w := range later {
						if Compare("python", v, w) != -1 || Compare("pypi", w, v) != 1 {
							t.Errorf("%s should be older than %s", v, w)
						}
					}
				}
			}
		}
	}
	// A version that is not PEP 440 is still compared, not dropped.
	if Compare("python", "2024a", "2025b") != -1 {
		t.Error("an unusual version was not compared")
	}
	for a, b := range map[string]string{"Foo_Bar": "foo-bar", "ruamel.yaml": "ruamel-yaml", "Typing__Extensions": "typing-extensions", "PyYAML": "pyyaml"} {
		if pypiName(a) != b || !sameName("PyPI", a, b) || indexKey("PyPI", a) != indexKey("PyPI", b) {
			t.Errorf("%s is not taken for %s", a, b)
		}
	}
	if sameName("Maven", "a.b:c_d", "a.b:c-d") {
		t.Error("Python's naming rule was applied to another ecosystem")
	}
}
