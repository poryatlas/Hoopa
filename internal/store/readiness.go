package store

// RouteReadiness describes local prerequisites only. It never certifies a
// destination or changes the existing availability or routing decision.
type RouteReadiness struct {
	State          string `json:"state"`
	Reason         string `json:"reason"`
	Listener       string `json:"listener"`
	Dependency     string `json:"dependency"`
	Authentication string `json:"authentication"`
	Outbound       string `json:"outbound"`
	Candidates     int    `json:"candidates"`
	Eligible       int    `json:"eligible"`
}
