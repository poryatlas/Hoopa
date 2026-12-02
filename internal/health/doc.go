// Package health implements pure three-signal subscription and route health
// projection (plan_quota, refresh_health, node_availability), exact integer
// quota/expiry threshold evaluation, and multi-round anti-false-positive
// route-vs-subscription outage verdict and escalation state machines.
package health
