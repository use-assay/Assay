package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Event is one change seen between two consecutive successful observations
// of an address. Days between the two can be more than one when a lookup in
// between failed; the change happened somewhere in that interval.
type Event struct {
	Address string
	Group   string
	From    string // date of the earlier observation
	To      string // date of the later observation
	Kind    string // listed, delisted, tags, name, domain
	Added   []string
	Removed []string
	Detail  string
}

// Run is one stretch of days an address was listed. A run is censored at the
// start when the address was already listed at its first successful
// observation, and at the end when it was still listed at its last: its true
// length is then longer than observed.
type Run struct {
	Address       string
	Start, End    string
	Days          int
	CensoredStart bool
	CensoredEnd   bool
}

// Analysis is what the report prints.
type Analysis struct {
	Dates        []string
	Groups       map[string]int
	Observations int
	Errors       int
	// AddressDays is the total length of the intervals between consecutive
	// successful observations: the exposure adverse-tag changes are counted
	// against.
	AddressDays    int
	Events         []Event
	AdverseAdded   int
	AdverseRemoved int
	Runs           []Run
}

type obs struct {
	date   string
	status string
	name   string
	domain string
	tags   []string
}

func analyze(snaps []*Snapshot) Analysis {
	a := Analysis{Groups: map[string]int{}}
	history := map[string][]obs{}
	group := map[string]string{}
	for _, s := range snaps {
		a.Dates = append(a.Dates, s.Date)
		for _, e := range s.Entries {
			a.Observations++
			if _, ok := group[e.Address]; !ok {
				group[e.Address] = e.Group
				a.Groups[e.Group]++
			}
			if e.Status == statusError {
				a.Errors++
				continue
			}
			history[e.Address] = append(history[e.Address], obs{s.Date, e.Status, e.Name, e.Domain, e.Tags})
		}
	}
	addrs := make([]string, 0, len(history))
	for addr := range history {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)

	for _, addr := range addrs {
		h := history[addr]
		for i := 1; i < len(h); i++ {
			prev, cur := h[i-1], h[i]
			a.AddressDays += daysBetween(prev.date, cur.date)
			ev := Event{Address: addr, Group: group[addr], From: prev.date, To: cur.date}
			pa, ca := adverse(prev), adverse(cur)
			added, removed := setDelta(pa, ca)
			a.AdverseAdded += len(added)
			a.AdverseRemoved += len(removed)
			switch {
			case prev.status == statusListed && cur.status == statusNotListed:
				ev.Kind, ev.Removed = "delisted", prev.tags
				a.Events = append(a.Events, ev)
			case prev.status == statusNotListed && cur.status == statusListed:
				ev.Kind, ev.Added = "listed", cur.tags
				a.Events = append(a.Events, ev)
			case prev.status == statusListed && cur.status == statusListed:
				if add, rem := setDelta(prev.tags, cur.tags); len(add)+len(rem) > 0 {
					e := ev
					e.Kind, e.Added, e.Removed = "tags", add, rem
					a.Events = append(a.Events, e)
				}
				if prev.name != cur.name {
					e := ev
					e.Kind, e.Detail = "name", fmt.Sprintf("%q -> %q", prev.name, cur.name)
					a.Events = append(a.Events, e)
				}
				if prev.domain != cur.domain {
					e := ev
					e.Kind, e.Detail = "domain", fmt.Sprintf("%q -> %q", prev.domain, cur.domain)
					a.Events = append(a.Events, e)
				}
			}
		}
		a.Runs = append(a.Runs, runs(addr, h)...)
	}
	return a
}

// adverse returns the adverse tags an observation carries; an unlisted
// address carries none.
func adverse(o obs) []string {
	if o.status != statusListed {
		return nil
	}
	var out []string
	for _, t := range o.tags {
		for _, a := range adverseTags {
			if t == a {
				out = append(out, t)
			}
		}
	}
	return out
}

func setDelta(from, to []string) (added, removed []string) {
	in := func(s []string, v string) bool {
		for _, x := range s {
			if x == v {
				return true
			}
		}
		return false
	}
	for _, v := range to {
		if !in(from, v) {
			added = append(added, v)
		}
	}
	for _, v := range from {
		if !in(to, v) {
			removed = append(removed, v)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func runs(addr string, h []obs) []Run {
	var out []Run
	var cur *Run
	for i, o := range h {
		if o.status == statusListed {
			if cur == nil {
				cur = &Run{Address: addr, Start: o.date, CensoredStart: i == 0}
			}
			cur.End = o.date
			continue
		}
		if cur != nil {
			cur.Days = daysBetween(cur.Start, cur.End) + 1
			out = append(out, *cur)
			cur = nil
		}
	}
	if cur != nil {
		cur.Days = daysBetween(cur.Start, cur.End) + 1
		cur.CensoredEnd = true
		out = append(out, *cur)
	}
	return out
}

func daysBetween(from, to string) int {
	a, errA := time.Parse(time.DateOnly, from)
	b, errB := time.Parse(time.DateOnly, to)
	if errA != nil || errB != nil {
		return 0
	}
	return int(b.Sub(a).Hours() / 24)
}

func renderReport(a Analysis) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	p("# StellarExpert directory churn\n\n")
	p("- Snapshots: %d (%s to %s)\n", len(a.Dates), a.Dates[0], a.Dates[len(a.Dates)-1])
	groups := make([]string, 0, len(a.Groups))
	var total int
	for g, n := range a.Groups {
		groups = append(groups, fmt.Sprintf("%s %d", g, n))
		total += n
	}
	sort.Strings(groups)
	p("- Addresses: %d (%s)\n", total, strings.Join(groups, ", "))
	p("- Lookups: %d, of which failed: %d (gaps, not observations)\n", a.Observations, a.Errors)
	p("- Address-days observed: %d\n\n", a.AddressDays)

	p("## Adverse tags (%s)\n\n", strings.Join(adverseTags, ", "))
	p("| | Count |\n| --- | --- |\n")
	p("| Added | %d |\n| Removed (tag edit or delisting) | %d |\n\n", a.AdverseAdded, a.AdverseRemoved)
	changes := a.AdverseAdded + a.AdverseRemoved
	switch {
	case a.AddressDays == 0:
		p("Fewer than two snapshots: no interval observed yet, so no rate.\n\n")
	case changes == 0:
		// Rule of three: with zero events in N trials, the one-sided 95%
		// upper bound on the per-trial rate is about 3/N.
		p("No adverse-tag change in %d address-days. Rule-of-three 95%% upper bound: %.4f changes per address-day (one per %.0f address-days).\n\n",
			a.AddressDays, 3/float64(a.AddressDays), float64(a.AddressDays)/3)
	default:
		p("%d adverse-tag changes in %d address-days: %.4f per address-day.\n\n",
			changes, a.AddressDays, float64(changes)/float64(a.AddressDays))
	}

	p("## Changes\n\n")
	if len(a.Events) == 0 {
		p("None observed.\n\n")
	} else {
		p("| Address | Group | Between | Change | Added | Removed | Detail |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, e := range a.Events {
			p("| `%s` | %s | %s – %s | %s | %s | %s | %s |\n", e.Address, e.Group, e.From, e.To, e.Kind,
				strings.Join(e.Added, ", "), strings.Join(e.Removed, ", "), e.Detail)
		}
		p("\n")
	}

	p("## Listing lifetimes\n\n")
	var complete, censored []Run
	for _, r := range a.Runs {
		if r.CensoredStart || r.CensoredEnd {
			censored = append(censored, r)
		} else {
			complete = append(complete, r)
		}
	}
	p("- Listing runs observed: %d; still open at an edge of the window (censored): %d; complete: %d\n",
		len(a.Runs), len(censored), len(complete))
	if len(complete) > 0 {
		sort.Slice(complete, func(i, j int) bool { return complete[i].Days < complete[j].Days })
		p("- Complete runs, shortest first:\n")
		for _, r := range complete {
			p("  - `%s`: %d days (%s – %s)\n", r.Address, r.Days, r.Start, r.End)
		}
	}
	p("\nA censored run only bounds a lifetime from below: the listing lasted at least as long as the window shows.\n")
	return b.String()
}
