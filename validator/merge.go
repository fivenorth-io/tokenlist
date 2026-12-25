package validator

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Held is a card whose version in the repo waits.
type Held struct {
	Path string
	// Live is true when the card stays in its last valid version and false when it is new and left out.
	Live   bool
	Reason string
}

const (
	kept    = iota // the live version stays, the repo has a bad one or none
	updated        // the repo's version of a live card
	added
)

type pick struct {
	entry    Entry
	standing int
	live     int
	next     int
}

// Merge returns the cards an app shows once it read next while it showed live, and the cards that wait.
// failed holds the cards of the same revision that are invalid on their own.
// A live card is never dropped and keeps its identity, asset key and decimals.
func Merge[T any](live, next []T, failed []Held, entry func(T) Entry) ([]T, []Held) {
	merged, held := mergeOnce(live, next, failed, entry)
	// A card can fit once the one it conflicts with waits.
	for len(held) > 0 {
		before := len(held)
		merged, held = mergeOnce(merged, next, failed, entry)
		if len(held) >= before {
			break
		}
	}
	return merged, held
}

func mergeOnce[T any](live, next []T, failed []Held, entry func(T) Entry) ([]T, []Held) {
	picks, held := merge(entriesOf(live, entry), entriesOf(next, entry), failed)
	merged := make([]T, len(picks))
	for i, p := range picks {
		if p.standing == kept {
			merged[i] = live[p.live]
		} else {
			merged[i] = next[p.next]
		}
	}
	return merged, held
}

func entriesOf[T any](cards []T, entry func(T) Entry) []Entry {
	entries := make([]Entry, len(cards))
	for i, card := range cards {
		entries[i] = entry(card)
	}
	return entries
}

func identityOf(e Entry) string {
	return e.Network + "\x00" + e.AdminParty + "\x00" + e.InstrumentID
}

func merge(live, next []Entry, failed []Held) ([]pick, []Held) {
	held := map[string]Held{}
	hold := func(path string, isLive bool, reason string) {
		h, ok := held[path]
		if !ok {
			h = Held{Path: path, Reason: reason}
		}
		h.Live = h.Live || isLive
		held[path] = h
	}
	broken := map[string]bool{}
	for _, f := range failed {
		broken[f.Path] = true
		hold(f.Path, false, withoutPath(f.Path, f.Reason))
	}
	versions := map[string][]int{}
	for i, e := range next {
		versions[identityOf(e)] = append(versions[identityOf(e)], i)
	}

	var picks []pick
	known := map[int]bool{}
	for i, old := range live {
		p := pick{entry: old, standing: kept, live: i}
		path, current := old.Path, []Entry(nil)
		version, ok := versionOf(old, versions[identityOf(old)], next, broken)
		if ok {
			known[version] = true
			path, current = next[version].Path, next[version:version+1]
		}
		if err := ValidateTransition([]Entry{old}, current); err != nil {
			hold(path, true, withoutPath(old.Path, err.Error()))
		} else {
			p.entry, p.standing, p.next = next[version], updated, version
		}
		picks = append(picks, p)
	}
	for i, e := range next {
		if !known[i] {
			picks = append(picks, pick{entry: e, standing: added, live: -1, next: i})
		}
	}

	sortPicks(picks)
	for lost := conflicts(live, picks); len(lost) > 0; lost = conflicts(live, picks) {
		var left []pick
		for i, p := range picks {
			reason, waits := lost[i]
			if waits {
				hold(p.entry.Path, p.live >= 0, reason)
			}
			switch {
			case !waits:
				left = append(left, p)
			case p.live >= 0:
				left = append(left, pick{entry: live[p.live], standing: kept, live: p.live})
			}
		}
		picks = left
		sortPicks(picks)
	}

	waiting := make([]Held, 0, len(held))
	for _, h := range held {
		waiting = append(waiting, h)
	}
	slices.SortFunc(waiting, func(a, b Held) int { return cmp.Compare(a.Path, b.Path) })
	return picks, waiting
}

func sortPicks(picks []pick) {
	slices.SortStableFunc(picks, func(a, b pick) int {
		return cmp.Or(cmp.Compare(a.entry.Path, b.entry.Path), cmp.Compare(a.standing, b.standing))
	})
}

// versionOf finds old in next by identity. Another folder counts only when old's own file is gone.
func versionOf(old Entry, versions []int, next []Entry, broken map[string]bool) (int, bool) {
	for _, i := range versions {
		if next[i].Path == old.Path {
			return i, true
		}
	}
	if len(versions) != 1 || broken[old.Path] {
		return 0, false
	}
	return versions[0], true
}

// Conflicts are settled in this order, one kind at a time, so a card that waits doesn't hold back another one.
const (
	withLive = iota // the other card's live version conflicts too
	twoUpdated
	newCard
	noWait
)

func orderOf(live []Entry, p, other pick) int {
	switch {
	case other.live >= 0 && ValidateSet([]Entry{live[other.live], p.entry}) != nil:
		return withLive
	case p.standing == updated && other.standing == updated:
		return twoUpdated
	case p.standing == added:
		return newCard
	}
	return noWait
}

// conflicts names the cards that have to wait next.
func conflicts(live []Entry, picks []pick) map[int]string {
	entries := make([]Entry, len(picks))
	for i, p := range picks {
		entries[i] = p.entry
	}
	if ValidateSet(entries) == nil {
		return nil
	}
	lost, first := map[int]string{}, noWait
	for i, p := range picks {
		for j, other := range picks {
			if i == j || p.standing == kept {
				continue
			}
			err := ValidateSet([]Entry{other.entry, p.entry})
			if err == nil {
				continue
			}
			order := orderOf(live, p, other)
			if order == noWait || order > first {
				continue
			}
			if order < first {
				first = order
				clear(lost)
			}
			if _, ok := lost[i]; !ok {
				lost[i] = fmt.Sprintf("%s (with %s)", withoutPath(p.entry.Path, err.Error()), other.entry.Path)
			}
		}
	}
	return lost
}

func withoutPath(path, reason string) string {
	return strings.TrimPrefix(reason, path+": ")
}
