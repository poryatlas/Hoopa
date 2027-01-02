package policy

//go:noinline
func containsString(s []string, target string) bool {
	for i := range s {
		if s[i] == target {
			return true
		}
	}
	return false
}

//go:noinline
func cloneRules(in []PolicyRule) []PolicyRule {
	if in == nil {
		return nil
	}
	out := make([]PolicyRule, len(in))
	copy(out, in)
	return out
}

//go:noinline
func equalRuleSlice(a, b []Rule) bool {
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
func containsRuleItem(s []Rule, target Rule) bool {
	for i := range s {
		if s[i] == target {
			return true
		}
	}
	return false
}

//go:noinline
func containsRule(s []PolicyRule, target PolicyRule) bool {
	for i := range s {
		if s[i] == target {
			return true
		}
	}
	return false
}

//go:noinline
func compactStrings(s []string) []string {
	if len(s) < 2 {
		return s
	}
	k := 1
	for i := 1; i < len(s); i++ {
		if s[i] != s[i-1] {
			s[k] = s[i]
			k++
		}
	}
	clear(s[k:])
	return s[:k]
}
