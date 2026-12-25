package validator

import (
	"cmp"
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"testing"
)

func card(name string, mutate func(*Entry)) Entry {
	e := Entry{
		Path: "testnet/" + name + "/info.json", Network: "testnet", AssetKey: name, AdminParty: "issuer-" + name, InstrumentID: name,
		IssuerName: "Issuer " + name, RegistryURL: "https://" + name + ".example/registry", Logo: "logo.png", Decimals: 10,
	}
	if mutate != nil {
		mutate(&e)
	}
	return e
}

func sameIssuer(name string) func(*Entry) {
	return func(e *Entry) {
		e.AdminParty, e.IssuerName, e.RegistryURL = "shared", name, "https://shared.example/registry"
	}
}

func self(e Entry) Entry { return e }

func byPath(entries []Entry) []Entry {
	entries = slices.Clone(entries)
	slices.SortFunc(entries, func(a, b Entry) int { return cmp.Compare(a.Path, b.Path) })
	return entries
}

func TestMergeHoldsBackOnlyTheBadCard(t *testing.T) {
	a, b, c := card("a", nil), card("b", nil), card("c", nil)
	b2 := card("b", func(e *Entry) { e.IssuerName = "Renamed" })
	n := card("n", nil)
	feed := func(e *Entry) { e.IssuerFeedID = "testnet:feed" }
	signer := func(e *Entry) { e.IssuerKeys = []IssuerKey{{Kid: "k1", PublicKey: "key", Codec: CodecV2}} }
	newLogo := card("b", sameIssuer("X"))
	newLogo.Logo = "new.png"
	removed := "asset removed, identity changed, or assetKey renamed; disable instead"
	for _, tc := range []struct {
		name       string
		live, next []Entry
		failed     []Held
		want       []Entry
		held       []Held
	}{
		{name: "nothing live yet", next: []Entry{a, b}, want: []Entry{a, b}},
		{name: "every card is fine", live: []Entry{a, b}, next: []Entry{a, b2, n}, want: []Entry{a, b2, n}},
		{
			name: "a live card is invalid", live: []Entry{a, b}, next: []Entry{b2, n}, failed: []Held{{Path: a.Path, Reason: "bad logo"}},
			want: []Entry{a, b2, n}, held: []Held{{Path: a.Path, Live: true, Reason: "bad logo"}},
		},
		{
			name: "a new card is invalid", live: []Entry{a, b}, next: []Entry{a, b2}, failed: []Held{{Path: n.Path, Reason: "bad logo"}},
			want: []Entry{a, b2}, held: []Held{{Path: n.Path, Reason: "bad logo"}},
		},
		{
			name: "a live card is gone", live: []Entry{a, b}, next: []Entry{b2, n},
			want: []Entry{a, b2, n}, held: []Held{{Path: a.Path, Live: true, Reason: removed}},
		},
		{
			name: "another admin party", live: []Entry{a, b}, next: []Entry{card("a", func(e *Entry) { e.AdminParty = "other" }), b2},
			want: []Entry{a, b2}, held: []Held{{Path: a.Path, Live: true, Reason: removed}},
		},
		{
			name: "another instrument", live: []Entry{a, b}, next: []Entry{card("a", func(e *Entry) { e.InstrumentID = "other" }), b2},
			want: []Entry{a, b2}, held: []Held{{Path: a.Path, Live: true, Reason: removed}},
		},
		{
			name: "another key", live: []Entry{a, b}, next: []Entry{card("a", func(e *Entry) { e.AssetKey = "A" }), b2},
			want: []Entry{a, b2}, held: []Held{{Path: a.Path, Live: true, Reason: removed}},
		},
		{
			name: "other decimals", live: []Entry{a, b}, next: []Entry{card("a", func(e *Entry) { e.Decimals = 6 }), b2},
			want: []Entry{a, b2}, held: []Held{{Path: a.Path, Live: true, Reason: "decimals cannot change for an existing asset"}},
		},
		{
			name: "another admin party in another folder", live: []Entry{a, b},
			next: []Entry{card("a", func(e *Entry) { e.AdminParty, e.Path = "other", n.Path }), b2},
			want: []Entry{a, b2}, held: []Held{
				{Path: a.Path, Live: true, Reason: removed},
				{Path: n.Path, Reason: "duplicate asset key, identity, or path (with " + a.Path + ")"},
			},
		},
		{
			name: "a new card takes a live key", live: []Entry{a, b}, next: []Entry{a, b2, card("n", func(e *Entry) { e.AssetKey = "A" })},
			want: []Entry{a, b2}, held: []Held{{Path: n.Path, Reason: "duplicate asset key, identity, or path (with " + a.Path + ")"}},
		},
		{
			name: "a new card takes the key of a live card that is gone", live: []Entry{a, b}, next: []Entry{b, card("n", func(e *Entry) { e.AssetKey = "a" })},
			want: []Entry{a, b}, held: []Held{
				{Path: a.Path, Live: true, Reason: removed},
				{Path: n.Path, Reason: "duplicate asset key, identity, or path (with " + a.Path + ")"},
			},
		},
		{
			name: "two new cards share a key", live: []Entry{a}, next: []Entry{a, card("c", func(e *Entry) { e.AssetKey = "x" }), card("n", func(e *Entry) { e.AssetKey = "X" }), b},
			want: []Entry{a, b}, held: []Held{
				{Path: c.Path, Reason: "duplicate asset key, identity, or path (with " + n.Path + ")"},
				{Path: n.Path, Reason: "duplicate asset key, identity, or path (with " + c.Path + ")"},
			},
		},
		{
			name: "a new card has the feed that a live card gets", live: []Entry{a, b}, next: []Entry{card("a", feed), card("n", feed), b},
			want: []Entry{card("a", feed), b}, held: []Held{{Path: n.Path, Reason: "duplicate issuer feed ID \"testnet:feed\" (with " + a.Path + ")"}},
		},
		{
			name: "two live cards get the same feed", live: []Entry{a, b, c}, next: []Entry{card("a", feed), card("b", feed), c, n},
			want: []Entry{a, b, c, n}, held: []Held{
				{Path: a.Path, Live: true, Reason: "duplicate issuer feed ID \"testnet:feed\" (with " + b.Path + ")"},
				{Path: b.Path, Live: true, Reason: "duplicate issuer feed ID \"testnet:feed\" (with " + a.Path + ")"},
			},
		},
		{
			name: "a live card fits once the one it conflicts with waits", live: []Entry{a, b},
			next: []Entry{card("a", signer), card("b", func(e *Entry) { signer(e); feed(e) }), card("n", feed)},
			want: []Entry{card("a", signer), b, card("n", feed)},
			held: []Held{{Path: b.Path, Live: true, Reason: "issuer key is already used by another admin party in testnet; use a separate key per admin party (with " + a.Path + ")"}},
		},
		{
			name: "a new card is pasted over a live one too", live: []Entry{a, b}, next: []Entry{card("n", func(e *Entry) { e.Path = a.Path }), b2, n},
			want: []Entry{a, b2, n}, held: []Held{{Path: a.Path, Live: true, Reason: removed}},
		},
		{
			name: "a copy of a live card in another folder", live: []Entry{a, b}, next: []Entry{card("a", func(e *Entry) { e.IssuerName = "Renamed" }), card("a", func(e *Entry) { e.Path = n.Path }), b},
			want: []Entry{card("a", func(e *Entry) { e.IssuerName = "Renamed" }), b},
			held: []Held{{Path: n.Path, Reason: "duplicate asset key, identity, or path (with " + a.Path + ")"}},
		},
		{
			name: "a copy of a live card that is invalid", live: []Entry{a, b}, next: []Entry{card("a", func(e *Entry) { e.Path = n.Path }), b}, failed: []Held{{Path: a.Path, Reason: "bad logo"}},
			want: []Entry{a, b}, held: []Held{
				{Path: a.Path, Live: true, Reason: "bad logo"},
				{Path: n.Path, Reason: "duplicate asset key, identity, or path (with " + a.Path + ")"},
			},
		},
		{
			name: "a live card is gone and two folders have a copy", live: []Entry{a, b}, next: []Entry{card("a", func(e *Entry) { e.Path = c.Path }), card("a", func(e *Entry) { e.Path = n.Path }), b},
			want: []Entry{a, b}, held: []Held{
				{Path: a.Path, Live: true, Reason: removed},
				{Path: c.Path, Reason: "duplicate asset key, identity, or path (with " + a.Path + ")"},
				{Path: n.Path, Reason: "duplicate asset key, identity, or path (with " + a.Path + ")"},
			},
		},
		{
			name: "a live card moves to another folder", live: []Entry{a, b}, next: []Entry{card("a", func(e *Entry) { e.Path = n.Path }), b},
			want: []Entry{b, card("a", func(e *Entry) { e.Path = n.Path })},
		},
		{
			name: "an issuer renames all its cards", live: []Entry{card("a", sameIssuer("X")), card("b", sameIssuer("X"))}, next: []Entry{card("a", sameIssuer("Y")), card("b", sameIssuer("Y")), card("c", sameIssuer("Y"))},
			want: []Entry{card("a", sameIssuer("Y")), card("b", sameIssuer("Y")), card("c", sameIssuer("Y"))},
		},
		{
			name: "an issuer renames one of its cards", live: []Entry{card("a", sameIssuer("X")), card("b", sameIssuer("X")), c}, next: []Entry{card("a", sameIssuer("Y")), card("b", sameIssuer("X")), c, n},
			want: []Entry{card("a", sameIssuer("X")), card("b", sameIssuer("X")), c, n},
			held: []Held{{Path: a.Path, Live: true, Reason: "inconsistent issuerName for admin (with " + b.Path + ")"}},
		},
		{
			name: "an issuer renames one of its cards and updates another", live: []Entry{card("a", sameIssuer("X")), card("b", sameIssuer("X"))}, next: []Entry{card("a", sameIssuer("Y")), newLogo},
			want: []Entry{card("a", sameIssuer("X")), newLogo},
			held: []Held{{Path: a.Path, Live: true, Reason: "inconsistent issuerName for admin (with " + b.Path + ")"}},
		},
		{
			name: "an issuer renames all its cards and one is invalid", live: []Entry{card("a", sameIssuer("X")), card("b", sameIssuer("X")), c},
			next: []Entry{card("a", sameIssuer("Y")), c, card("n", sameIssuer("Y"))}, failed: []Held{{Path: b.Path, Reason: "bad logo"}},
			want: []Entry{card("a", sameIssuer("X")), card("b", sameIssuer("X")), c}, held: []Held{
				{Path: a.Path, Live: true, Reason: "inconsistent issuerName for admin (with " + b.Path + ")"},
				{Path: b.Path, Live: true, Reason: "bad logo"},
				{Path: n.Path, Reason: "inconsistent issuerName for admin (with " + b.Path + ")"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, held := Merge(tc.live, tc.next, tc.failed, self)
			if want := byPath(tc.want); !reflect.DeepEqual(got, want) {
				t.Errorf("cards:\n got %+v\nwant %+v", got, want)
			}
			if len(held) != len(tc.held) || len(held) > 0 && !reflect.DeepEqual(held, tc.held) {
				t.Errorf("held:\n got %+v\nwant %+v", held, tc.held)
			}
			again, heldAgain := Merge(got, tc.next, tc.failed, self)
			if !reflect.DeepEqual(again, got) || !reflect.DeepEqual(heldAgain, held) {
				t.Errorf("a second read changed the result:\ncards %+v\n held %+v", again, heldAgain)
			}
		})
	}
}

func TestMergeNeverDropsALiveCard(t *testing.T) {
	a, twin := card("a", nil), card("b", func(e *Entry) { e.AssetKey = "A" })
	for _, next := range [][]Entry{{card("c", nil)}, {a, twin, card("c", nil)}} {
		got, held := Merge([]Entry{a, twin}, next, nil, self)
		if want := []Entry{a, twin, card("c", nil)}; !reflect.DeepEqual(got, want) || len(held) != 2 || !held[0].Live || !held[1].Live {
			t.Fatalf("live cards that conflict with each other: got %+v, held %+v", got, held)
		}
	}
}

func TestMergeReturnsTheCallersCards(t *testing.T) {
	type file struct {
		entry Entry
		body  string
	}
	live := []file{{card("a", nil), "a live"}, {card("b", nil), "b live"}}
	next := []file{{card("a", nil), "a next"}, {card("b", func(e *Entry) { e.Decimals = 2 }), "b next"}, {card("c", nil), "c next"}}
	got, held := Merge(live, next, nil, func(f file) Entry { return f.entry })
	var bodies []string
	for _, f := range got {
		bodies = append(bodies, f.body)
	}
	if want := []string{"a next", "b live", "c next"}; !slices.Equal(bodies, want) || len(held) != 1 {
		t.Fatalf("cards %q, want %q; held %+v", bodies, want, held)
	}
}

func randomCard(r *rand.Rand) Entry {
	pick := func(options ...string) string { return options[r.Intn(len(options))] }
	e := Entry{
		Path: "testnet/" + pick("p1", "p2", "p3", "p4", "p5", "p6") + "/info.json", Network: "testnet", AssetKey: pick("k1", "K1", "k2", "k3", "k4", "k5"),
		AdminParty: pick("x", "y", "z"), InstrumentID: pick("i1", "i2", "i3"), IssuerName: pick("N", "N", "M"), RegistryURL: "https://registry.example", Decimals: int64(r.Intn(5) / 4),
	}
	if r.Intn(3) == 0 {
		e.IssuerKeys = []IssuerKey{{Kid: pick("kid-1", "KID-1", "kid-2"), PublicKey: pick("pk1", "pk2", "pk3"), Codec: pick(CodecV2, CodecV2, CodecV3)}}
		e.IssuerFeedID = pick("testnet:f1", "testnet:F1", "testnet:f2", "testnet:f3")
	}
	return e
}

func randomSet(r *rand.Rand, size int) []Entry {
	var set []Entry
	for range size * 4 {
		if len(set) == size {
			break
		}
		if e := randomCard(r); ValidateSet(append(slices.Clone(set), e)) == nil {
			set = append(set, e)
		}
	}
	return set
}

func randomNext(r *rand.Rand, live []Entry) ([]Entry, []Held) {
	var next []Entry
	var failed []Held
	paths := map[string]bool{}
	add := func(e Entry) {
		switch {
		case paths[e.Path]:
		case r.Intn(6) == 0:
			failed = append(failed, Held{Path: e.Path, Reason: "invalid"})
			paths[e.Path] = true
		default:
			next = append(next, e)
			paths[e.Path] = true
		}
	}
	for _, e := range live {
		changed := randomCard(r)
		switch r.Intn(9) {
		case 0:
			continue
		case 1:
			e.AdminParty = changed.AdminParty
		case 2:
			e.InstrumentID = changed.InstrumentID
		case 3:
			e.AssetKey = changed.AssetKey
		case 4:
			e.Decimals = changed.Decimals
		case 5:
			e.Path = changed.Path
		case 6:
			e.IssuerName = changed.IssuerName
		case 7:
			e.IssuerKeys, e.IssuerFeedID = changed.IssuerKeys, changed.IssuerFeedID
		}
		add(e)
	}
	for range r.Intn(4) {
		add(randomCard(r))
	}
	return next, failed
}

func TestMergeKeepsItsRulesOnRandomLists(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	shuffled := func(entries []Entry) []Entry {
		entries = slices.Clone(entries)
		r.Shuffle(len(entries), func(i, j int) { entries[i], entries[j] = entries[j], entries[i] })
		return entries
	}
	sameCard := func(a, b Held) bool { return a.Path == b.Path && a.Live == b.Live }
	clean, waited := 0, 0
	for round := range 30000 {
		live := randomSet(r, r.Intn(5))
		next, failed := randomNext(r, live)
		got, held := Merge(live, next, failed, self)
		fail := func(format string, args ...any) {
			t.Helper()
			t.Fatalf("round %d: %s\n  live %+v\n  next %+v\nfailed %+v\n   got %+v\n  held %+v", round, fmt.Sprintf(format, args...), live, next, failed, got, held)
		}
		if err := ValidateSet(got); err != nil {
			fail("the result is no valid set: %v", err)
		}
		if err := ValidateTransition(live, got); err != nil {
			fail("a live card lost its identity: %v", err)
		}
		if again, heldAgain := Merge(got, next, failed, self); !reflect.DeepEqual(again, got) || !slices.EqualFunc(heldAgain, held, sameCard) {
			fail("a second read gives %+v, held %+v", again, heldAgain)
		}
		if other, heldOther := Merge(shuffled(live), shuffled(next), failed, self); !reflect.DeepEqual(other, got) || !reflect.DeepEqual(heldOther, held) {
			fail("another order gives %+v, held %+v", other, heldOther)
		}
		waits := map[string]Held{}
		for _, h := range held {
			waits[h.Path] = h
		}
		if len(failed) == 0 && ValidateSet(next) == nil && ValidateTransition(live, next) == nil {
			clean++
			if len(held) > 0 || !reflect.DeepEqual(got, byPath(append([]Entry{}, next...))) {
				fail("a valid list didn't go through whole")
			}
		}
		for _, f := range failed {
			if waits[f.Path].Reason != f.Reason {
				fail("%s isn't held for its own error", f.Path)
			}
		}
		shown := func(e Entry) bool {
			return slices.ContainsFunc(got, func(g Entry) bool { return reflect.DeepEqual(g, e) })
		}
		fits := func(e Entry) bool {
			_, waiting := waits[e.Path]
			list := append(slices.DeleteFunc(slices.Clone(got), func(g Entry) bool { return identityOf(g) == identityOf(e) }), e)
			return waiting && !shown(e) && ValidateSet(list) == nil && ValidateTransition(live, list) == nil
		}
		for _, e := range next {
			if _, ok := waits[e.Path]; !ok && !shown(e) {
				fail("%s is neither shown nor held", e.Path)
			}
			moved := slices.ContainsFunc(live, func(l Entry) bool { return identityOf(l) == identityOf(e) && l.Path != e.Path })
			rival := func(other Entry) bool {
				return other.Path != e.Path && fits(other) && ValidateSet([]Entry{other, e}) != nil
			}
			if fits(e) && !moved && !slices.ContainsFunc(next, rival) {
				fail("%s waits though it fits on the list", e.Path)
			}
		}
		for _, l := range live {
			if !shown(l) {
				continue
			}
			inNext := slices.ContainsFunc(next, func(e Entry) bool { return reflect.DeepEqual(e, l) })
			if h, ok := waits[l.Path]; !inNext && (!ok || !h.Live) && !slices.ContainsFunc(next, func(e Entry) bool { return identityOf(e) == identityOf(l) && waits[e.Path].Live }) {
				fail("%s stays in its live version and isn't held", l.Path)
			}
		}
		if len(held) > 0 {
			waited++
		}
	}
	if clean < 1000 || waited < 1000 {
		t.Fatalf("the lists cover too little: %d valid ones, %d with a held card", clean, waited)
	}
}
