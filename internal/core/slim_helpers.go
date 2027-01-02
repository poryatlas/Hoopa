package core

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
func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
