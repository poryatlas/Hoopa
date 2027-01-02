package notify

//go:noinline
func containsString(s []string, target string) bool {
	for i := range s {
		if s[i] == target {
			return true
		}
	}
	return false
}
