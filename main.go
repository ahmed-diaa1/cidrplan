// cidrplan audits an IP allocation plan.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"text/tabwriter"

	"github.com/ahmed-diaa1/cidrplan/plan"
)

func main() {
	var (
		file     = flag.String("f", "", "plan file: one \"name cidr\" per line, # for comments (default: standard input)")
		jsonOut  = flag.Bool("json", false, "print the report as JSON")
		freeIn   = flag.String("free", "", "list the free blocks of this parent, e.g. 10.0.0.0/16")
		freeBits = flag.Int("new-bits", 24, "size of the free blocks to look for inside -free")
		reserved = flag.String("reserved", "", "list the addresses a provider keeps inside each subnet: aws, azure or gcp")
		limit    = flag.Int("limit", 20, "how many free blocks to print")
	)
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "usage: cidrplan [flags] [planfile]\n\n")
		fmt.Fprintf(out, "Reads an IP plan, one \"name cidr\" per line, and reports overlaps between\n")
		fmt.Fprintf(out, "allocations, the total allocated, and optionally the free space left in a\n")
		fmt.Fprintf(out, "parent block or the addresses a cloud provider reserves in each subnet.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	path := *file
	if path == "" && flag.NArg() > 0 {
		path = flag.Arg(0)
	}
	var lines []string
	if path == "" {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		if err := sc.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "cidrplan: %v\n", err)
			os.Exit(1)
		}
	} else {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cidrplan: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		if err := sc.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "cidrplan: %v\n", err)
			os.Exit(1)
		}
	}

	entries, err := plan.Parse(lines)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cidrplan: %v\n", err)
		os.Exit(2)
	}
	report := plan.Analyse(entries)

	if *reserved != "" {
		for i := range report.Entries {
			addrs, err := plan.ReservedIn(*reserved, report.Entries[i].CIDR)
			if err != nil {
				fmt.Fprintf(os.Stderr, "cidrplan: %v\n", err)
				os.Exit(2)
			}
			for _, a := range addrs {
				report.Reserved = append(report.Reserved, fmt.Sprintf("%s %s", report.Entries[i].Name, a))
			}
		}
	}

	var free []plan.Block
	if *freeIn != "" {
		free, err = plan.FreeBlocks(*freeIn, entries, *freeBits)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cidrplan: %v\n", err)
			os.Exit(2)
		}
	}

	if *jsonOut {
		out := struct {
			plan.Report
			Free []plan.Block `json:"free_blocks,omitempty"`
		}{report, free}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(os.Stderr, "cidrplan: %v\n", err)
			os.Exit(1)
		}
		return
	}

	printReport(report)
	if len(free) > 0 {
		fmt.Printf("\nFree /%d blocks inside %s\n", *freeBits, *freeIn)
		shown := 0
		for _, b := range free {
			if shown >= *limit {
				fmt.Printf("  ... %d more\n", len(free)-shown)
				break
			}
			if b.Hosts < 0 {
				fmt.Printf("  %-20s IPv6 block\n", b.CIDR)
			} else {
				fmt.Printf("  %-20s %d usable addresses\n", b.CIDR, b.Hosts)
			}
			shown++
		}
	}
}

func printReport(r plan.Report) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tBLOCK\tADDRESSES")
	for _, e := range r.Entries {
		_, n, err := net.ParseCIDR(e.CIDR)
		count := 0
		if err == nil {
			ones, bitsTotal := n.Mask.Size()
			if bitsTotal == 32 {
				count = 1 << (32 - ones)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\n", e.Name, e.CIDR, count)
	}
	tw.Flush()

	fmt.Printf("\n%d allocations, %d IPv4 addresses\n", len(r.Entries), r.UsedHosts)

	if len(r.Overlaps) == 0 {
		fmt.Println("No overlaps.")
	} else {
		fmt.Println("\nOverlaps")
		for _, o := range r.Overlaps {
			if o.Shared < 0 {
				fmt.Printf("  %s and %s share %s\n", o.A, o.B, o.Example)
				continue
			}
			fmt.Printf("  %s and %s share %d addresses, starting at %s\n", o.A, o.B, o.Shared, o.Example)
		}
	}

	if len(r.Reserved) > 0 {
		fmt.Println("\nReserved by the provider inside these subnets")
		for _, a := range r.Reserved {
			fmt.Printf("  %s\n", a)
		}
	}
}
