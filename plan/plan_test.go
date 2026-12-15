package plan

import "testing"

func mustParse(t *testing.T, lines []string) []Entry {
	t.Helper()
	e, err := Parse(lines)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestParseAcceptsBothSeparators(t *testing.T) {
	e := mustParse(t, []string{
		"# office",
		"",
		"office 10.0.0.0/24",
		"lab, 10.0.1.0/24, isolated",
	})
	if len(e) != 2 {
		t.Fatalf("entries = %d", len(e))
	}
	if e[0].Name != "office" || e[0].CIDR != "10.0.0.0/24" {
		t.Errorf("first = %+v", e[0])
	}
	if e[1].Notes != "isolated" {
		t.Errorf("note = %q", e[1].Notes)
	}
}

func TestParseRejectsBadCIDR(t *testing.T) {
	if _, err := Parse([]string{"office 10.0.0.0/33"}); err == nil {
		t.Fatal("expected an error for an impossible prefix")
	}
	if _, err := Parse([]string{"justaname"}); err == nil {
		t.Fatal("expected an error for a line without a block")
	}
}

func TestAnalyseFindsOverlaps(t *testing.T) {
	r := Analyse(mustParse(t, []string{
		"office 10.0.0.0/24",
		"lab 10.0.0.128/25",
		"guest 10.0.2.0/24",
	}))
	if len(r.Overlaps) != 1 {
		t.Fatalf("overlaps = %+v", r.Overlaps)
	}
	o := r.Overlaps[0]
	if o.Shared != 128 {
		t.Errorf("shared = %d, want 128", o.Shared)
	}
	if o.Example != "10.0.0.128/25" {
		t.Errorf("example = %s", o.Example)
	}
}

func TestAnalyseNoOverlapForNeighbours(t *testing.T) {
	r := Analyse(mustParse(t, []string{
		"a 10.0.0.0/25",
		"b 10.0.0.128/25",
	}))
	if len(r.Overlaps) != 0 {
		t.Errorf("neighbouring blocks reported as overlapping: %+v", r.Overlaps)
	}
}

func TestAnalyseIPv6Overlap(t *testing.T) {
	r := Analyse(mustParse(t, []string{
		"core 2001:db8::/48",
		"site 2001:db8:0:1::/64",
	}))
	if len(r.Overlaps) != 1 {
		t.Fatalf("overlaps = %+v", r.Overlaps)
	}
	if r.Overlaps[0].Example != "2001:db8:0:1::/64" {
		t.Errorf("example = %s", r.Overlaps[0].Example)
	}
}

func TestFreeBlocksSkipsAllocatedSpace(t *testing.T) {
	entries := mustParse(t, []string{
		"office 10.0.0.0/25",
		"lab 10.0.0.128/25",
	})
	free, err := FreeBlocks("10.0.0.0/24", entries, 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(free) != 0 {
		t.Errorf("expected a full block to have no free space, got %+v", free)
	}

	free, err = FreeBlocks("10.0.0.0/23", entries, 24)
	if err != nil {
		t.Fatal(err)
	}
	if len(free) != 1 || free[0].CIDR != "10.0.1.0/24" {
		t.Errorf("free = %+v", free)
	}
}

func TestFreeBlocksRejectsImpossiblePrefix(t *testing.T) {
	if _, err := FreeBlocks("10.0.0.0/24", nil, 23); err == nil {
		t.Fatal("expected an error for a prefix longer than the parent")
	}
}

func TestUsableHostsExcludesNetworkAndBroadcast(t *testing.T) {
	cases := map[int]int{24: 254, 25: 126, 30: 2, 31: 2, 32: 1}
	for ones, want := range cases {
		if got := usableHosts(ones); got != want {
			t.Errorf("usableHosts(%d) = %d, want %d", ones, got, want)
		}
	}
}

func TestReservedInMatchesProviderRules(t *testing.T) {
	aws, err := ReservedIn("aws", "10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if len(aws) != 5 {
		t.Fatalf("aws reserved = %v", aws)
	}
	if aws[0] != "10.0.0.0" || aws[4] != "10.0.0.255" {
		t.Errorf("aws reserved = %v", aws)
	}

	gcp, err := ReservedIn("gcp", "10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if len(gcp) != 4 {
		t.Fatalf("gcp reserved = %v", gcp)
	}
	if _, err := ReservedIn("oracle", "10.0.0.0/24"); err == nil {
		t.Error("expected an error for an unknown provider")
	}
}

func TestFreeBlocksIPv6(t *testing.T) {
	entries := mustParse(t, []string{
		"site 2001:db8:0:1::/64",
		"lab 2001:db8:0:2::/64",
	})
	free, err := FreeBlocks("2001:db8::/48", entries, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(free) != 65534 {
		t.Fatalf("free = %d blocks, want 65534", len(free))
	}
	if free[0].CIDR != "2001:db8::/64" {
		t.Errorf("first free = %s", free[0].CIDR)
	}
	if free[1].CIDR != "2001:db8:0:3::/64" {
		t.Errorf("second free = %s, the allocated two should be skipped", free[1].CIDR)
	}
	if free[0].Hosts != -1 {
		t.Errorf("IPv6 blocks should not pretend to have a usable host count, got %d", free[0].Hosts)
	}
}

func TestFreeBlocksIPv6RefusesAnAbsurdSearch(t *testing.T) {
	if _, err := FreeBlocks("2001:db8::/32", nil, 64); err == nil {
		t.Fatal("a /32 to /64 search is four billion candidates and should be refused")
	}
	if _, err := FreeBlocks("2001:db8::/48", nil, 40); err == nil {
		t.Fatal("expected an error for a prefix longer than the parent")
	}
}

func TestFreeBlocksIPv4IgnoresIPv6Entries(t *testing.T) {
	entries := mustParse(t, []string{
		"office 10.0.0.0/25",
		"v6 2001:db8::/48",
	})
	free, err := FreeBlocks("10.0.0.0/24", entries, 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(free) != 1 || free[0].CIDR != "10.0.0.128/25" {
		t.Errorf("free = %+v", free)
	}
}
