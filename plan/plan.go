// Package plan audits an IP allocation plan: what overlaps, what is wasted,
// and where the next free block is.
package plan

import (
	"fmt"
	"math/big"
	"net"
	"sort"
	"strings"
)

// Entry is one line of the plan: a name and the block it was given.
type Entry struct {
	Name  string `json:"name"`
	CIDR  string `json:"cidr"`
	Notes string `json:"notes,omitempty"`

	net *net.IPNet
}

// Overlap is two allocations that share addresses.
type Overlap struct {
	A       string `json:"a"`
	B       string `json:"b"`
	Shared  int    `json:"shared_addresses"`
	Example string `json:"example_address"`
}

// Block is a free range inside a parent block.
type Block struct {
	CIDR  string `json:"cidr"`
	Hosts int    `json:"usable_addresses"`
}

// Report is the audit result.
type Report struct {
	Entries    []Entry   `json:"entries"`
	Overlaps   []Overlap `json:"overlaps"`
	Reserved   []string  `json:"reserved_warnings,omitempty"`
	Unusable   []string  `json:"unusable_entries,omitempty"`
	TotalHosts int       `json:"total_addresses"`
	UsedHosts  int       `json:"allocated_addresses"`
}

// Parse reads plan lines of the form "name, cidr" or "name cidr", ignoring
// blank lines and lines starting with #. A trailing comma-separated note is
// kept.
func Parse(lines []string) ([]Entry, error) {
	var out []Entry
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var name, cidr, note string
		if idx := strings.IndexAny(line, ", \t"); idx > 0 {
			name = strings.TrimSpace(line[:idx])
			rest := strings.TrimSpace(line[idx+1:])
			if j := strings.IndexAny(rest, ", \t"); j > 0 {
				cidr = strings.TrimSpace(rest[:j])
				note = strings.TrimSpace(strings.TrimLeft(rest[j:], ", \t"))
			} else {
				cidr = rest
			}
		} else {
			return nil, fmt.Errorf("line %d: expected \"name cidr\", got %q", i+1, raw)
		}
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", i+1, err)
		}
		out = append(out, Entry{Name: name, CIDR: cidr, Notes: note, net: n})
	}
	return out, nil
}

// Analyse finds the overlaps and totals up the allocation.
func Analyse(entries []Entry) Report {
	r := Report{Entries: entries}
	for i := range entries {
		e := &entries[i]
		if e.net == nil {
			_, n, err := net.ParseCIDR(e.CIDR)
			if err != nil {
				continue
			}
			e.net = n
		}
		ones, bitsTotal := e.net.Mask.Size()
		size := 1 << (bitsTotal - ones)
		if bitsTotal == 128 {
			size = 0 // address counts for IPv6 are not useful in a table
		}
		r.UsedHosts += size
	}

	for i := 0; i < len(entries); i++ {
		for j := i + 1; j < len(entries); j++ {
			a, b := entries[i], entries[j]
			if a.net == nil || b.net == nil {
				continue
			}
			if a.net.IP.To4() == nil && b.net.IP.To4() == nil {
				if ov := overlap6(a.net, b.net); ov != nil {
					r.Overlaps = append(r.Overlaps, Overlap{A: a.Name, B: b.Name, Shared: -1, Example: ov.String()})
				}
				continue
			}
			if ov, shared := overlap4(a.net, b.net); ov != nil {
				r.Overlaps = append(r.Overlaps, Overlap{A: a.Name, B: b.Name, Shared: shared, Example: ov.String()})
			}
		}
	}
	sort.Slice(r.Overlaps, func(i, j int) bool {
		if r.Overlaps[i].Shared != r.Overlaps[j].Shared {
			return r.Overlaps[i].Shared > r.Overlaps[j].Shared
		}
		return r.Overlaps[i].A < r.Overlaps[j].A
	})
	return r
}

// overlap4 returns the intersection of two IPv4 blocks and how many addresses
// they share, which is what makes an overlap worth fixing or harmless.
func overlap4(a, b *net.IPNet) (*net.IPNet, int) {
	aOnes, _ := a.Mask.Size()
	bOnes, _ := b.Mask.Size()
	ones := aOnes
	if bOnes > ones {
		ones = bOnes
	}
	if !a.Contains(b.IP) && !b.Contains(a.IP) {
		return nil, 0
	}
	// The more specific block is inside the other one, so it marks where the
	// shared range starts.
	inner := a
	if bOnes > aOnes {
		inner = b
	}
	block := &net.IPNet{IP: inner.IP.Mask(net.CIDRMask(ones, 32)), Mask: net.CIDRMask(ones, 32)}
	return block, 1 << (32 - ones)
}

func overlap6(a, b *net.IPNet) *net.IPNet {
	if a.Contains(b.IP) {
		return &net.IPNet{IP: b.IP.Mask(b.Mask), Mask: b.Mask}
	}
	if b.Contains(a.IP) {
		return &net.IPNet{IP: a.IP.Mask(a.Mask), Mask: a.Mask}
	}
	return nil
}

func ip4(ip net.IP) uint32 {
	v := ip.To4()
	if v == nil {
		return 0
	}
	return uint32(v[0])<<24 | uint32(v[1])<<16 | uint32(v[2])<<8 | uint32(v[3])
}

// FreeBlocks lists the /newBits blocks inside parent that no entry covers. Both
// address families are handled; IPv6 is dispatched to its own walk because the
// arithmetic needs 128 bits.
func FreeBlocks(parent string, entries []Entry, newBits int) ([]Block, error) {
	ip, pnet, err := net.ParseCIDR(parent)
	if err != nil {
		return nil, err
	}
	if ip.To4() == nil {
		return freeBlocks6(parent, entries, newBits)
	}
	pOnes, pBits := pnet.Mask.Size()
	if pBits != 32 {
		return nil, fmt.Errorf("%s is not an IPv4 or IPv6 block", parent)
	}
	if newBits < pOnes || newBits > 32 {
		return nil, fmt.Errorf("new prefix length %d does not fit inside %s", newBits, parent)
	}
	count := 1 << (newBits - pOnes)
	base := ip4(pnet.IP)
	var used []*net.IPNet
	for _, e := range entries {
		n := e.net
		if n == nil {
			_, parsed, err := net.ParseCIDR(e.CIDR)
			if err != nil {
				continue
			}
			n = parsed
		}
		if n.IP.To4() == nil {
			continue
		}
		used = append(used, n)
	}
	var free []Block
	for i := 0; i < count; i++ {
		shift := 32 - newBits
		start := base + uint32(i)<<uint(shift)
		candidate := &net.IPNet{IP: uint32ToIP(start), Mask: net.CIDRMask(newBits, 32)}
		if overlapsAny(candidate, used) {
			continue
		}
		free = append(free, Block{CIDR: candidate.String(), Hosts: usableHosts(newBits)})
	}
	return free, nil
}

func overlapsAny(candidate *net.IPNet, used []*net.IPNet) bool {
	for _, u := range used {
		if u.Contains(candidate.IP) || candidate.Contains(u.IP) {
			return true
		}
	}
	return false
}

// usableHosts is the number of addresses you can actually hand out: the network
// and broadcast addresses are not available in a normal IPv4 subnet.
func usableHosts(ones int) int {
	total := 1 << (32 - ones)
	if ones >= 31 {
		return total
	}
	return total - 2
}

func uint32ToIP(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// ReservedIn lists the addresses a cloud provider keeps for itself inside a
// subnet you create there. Allocating one of them to a host is the kind of
// mistake that only shows up later as an outage nobody can explain.

// ReservedIn returns the addresses a provider holds inside the given subnet.
func ReservedIn(provider, cidr string) ([]string, error) {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	ones, bitsTotal := n.Mask.Size()
	if bitsTotal != 32 {
		return nil, fmt.Errorf("reserved address check is IPv4 only")
	}
	if ones > 30 {
		return nil, nil
	}
	base := ip4(n.IP)
	size := uint32(1) << uint(32-ones)
	first, last := base+1, base+size-1
	switch strings.ToLower(provider) {
	case "aws", "azure":
		// AWS and Azure both keep the first four and the last address.
		return []string{
			uint32ToIP(base).String(),
			uint32ToIP(first).String(),
			uint32ToIP(base + 2).String(),
			uint32ToIP(base + 3).String(),
			uint32ToIP(last).String(),
		}, nil
	case "gcp":
		// GCP keeps the first two and the last two addresses of every subnet.
		return []string{
			uint32ToIP(base).String(),
			uint32ToIP(first).String(),
			uint32ToIP(last).String(),
			uint32ToIP(last - 1).String(),
		}, nil
	default:
		return nil, fmt.Errorf("unknown provider %q (aws, azure, gcp)", provider)
	}
}

// maxCandidates keeps a free block search from turning into a billion iteration
// loop. A /48 asked for /64 blocks is 65,536 candidates, which is fine; a /32
// asked for /64 is four billion, which is a mistake in the request.
const maxCandidates = 1 << 20

// freeBlocks6 walks an IPv6 parent with 128-bit arithmetic.
func freeBlocks6(parent string, entries []Entry, newBits int) ([]Block, error) {
	_, pnet, err := net.ParseCIDR(parent)
	if err != nil {
		return nil, err
	}
	pOnes, pBits := pnet.Mask.Size()
	if pBits != 128 {
		return nil, fmt.Errorf("%s is not an IPv6 block", parent)
	}
	if newBits < pOnes || newBits > 128 {
		return nil, fmt.Errorf("new prefix length %d does not fit inside %s", newBits, parent)
	}
	count := new(big.Int).Lsh(big.NewInt(1), uint(newBits-pOnes))
	if count.Cmp(big.NewInt(maxCandidates)) > 0 {
		return nil, fmt.Errorf("%s would need %s candidate blocks at /%d; use a longer prefix or a narrower parent",
			parent, count.String(), newBits)
	}

	base := new(big.Int).SetBytes(pnet.IP.To16())
	step := new(big.Int).Lsh(big.NewInt(1), uint(128-newBits))
	mask := net.CIDRMask(newBits, 128)

	var used []*net.IPNet
	for _, e := range entries {
		n := e.net
		if n == nil {
			_, parsed, err := net.ParseCIDR(e.CIDR)
			if err != nil || parsed.IP.To4() != nil {
				continue
			}
			n = parsed
		}
		if n.IP.To4() != nil {
			continue
		}
		used = append(used, n)
	}

	var free []Block
	candidate := new(big.Int).Set(base)
	for i := int64(0); i < count.Int64(); i++ {
		raw := candidate.FillBytes(make([]byte, 16))
		network := &net.IPNet{IP: net.IP(raw), Mask: mask}
		if !overlapsAny(network, used) {
			free = append(free, Block{CIDR: network.String(), Hosts: -1})
		}
		candidate.Add(candidate, step)
	}
	return free, nil
}
