package doctor

//go:noinline
func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

//go:noinline
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

//go:noinline
func containsString(s []string, target string) bool {
	for i := range s {
		if s[i] == target {
			return true
		}
	}
	return false
}
