# cidrplan

An IP plan is a spreadsheet that quietly stops being true. Someone adds a /25 for a lab inside a block that was already handed to the office, nobody notices because the two never talk to each other, and six months later the VPN pool hands an address to a laptop that already exists somewhere else. The symptom is a machine that cannot reach one particular host, which is one of the worst things to debug.

cidrplan reads a plan and tells you what overlaps before it bites, how much space is really allocated, and where the next free block is.

```
$ cidrplan testdata/plan.txt
NAME        BLOCK           ADDRESSES
office      10.10.0.0/24    256
lab         10.10.0.128/25  128
vpn         10.10.2.0/24    256
kubernetes  10.10.4.0/22    1024
management  10.10.8.0/24    256

5 allocations, 1920 IPv4 addresses

Overlaps
  office and lab share 128 addresses, starting at 10.10.0.128/25
```

The overlap line is the whole point. It names the two allocations and the exact range they collide on, which is what you need to decide which one moves.

## Building it

```
go build -o cidrplan .
```

Standard library only.

## Using it

```
cidrplan plan.txt
cidrplan -free 10.10.0.0/21 -new-bits 24 plan.txt
cidrplan -reserved aws plan.txt
cidrplan -json plan.txt | jq '.overlaps'
```

Flags come before the file name, which is how Go's flag package works: `cidrplan -free 10.10.0.0/21 plan.txt` is right, `cidrplan plan.txt -free ...` treats the flag as an argument.

The plan file is one allocation per line, `name cidr`, separated by a space or a comma. Blank lines and lines starting with `#` are skipped. Anything after a second separator is kept as a note:

```
# Cairo office plan
office      10.10.0.0/24
lab         10.10.0.128/25   shared with the office block by mistake
```

| Flag | Default | Meaning |
|---|---|---|
| `-f` | stdin | plan file, when you would rather not pass it as an argument |
| `-json` | off | print the report as JSON |
| `-free` | none | list the free blocks inside this parent, e.g. `10.10.0.0/16` |
| `-new-bits` | 24 | size of the free blocks to look for |
| `-reserved` | none | list the addresses a provider keeps inside each subnet: `aws`, `azure` or `gcp` |
| `-limit` | 20 | how many free blocks to print |
| `-version` | off | print the version and exit |

## What it works out

**Overlaps.** Every pair of allocations is compared, and the report gives the shared range and how many addresses it holds. A /25 inside a /24 shares 128 addresses; two neighbouring /25s share none and are correctly silent. IPv6 blocks are compared too, and reported with the shared prefix.

**Allocated space.** The total number of addresses in the plan, so a plan that has grown to 1,920 addresses inside a /21 is obvious before someone asks for more.

**Free space.** Given a parent block and a target prefix length, it walks every candidate block and keeps the ones no allocation touches. This is the question that comes up whenever something new needs a subnet.

**Provider reservations.** Each cloud provider keeps a few addresses in every subnet it creates, and putting a host on one of them is a mistake that surfaces much later as an outage. `-reserved` lists them per allocation.

| Provider | Reserved in each subnet |
|---|---|
| aws | first four and the last address |
| azure | first four and the last address |
| gcp | first two and the last two addresses |

These are the documented rules at the time of writing. Providers change them, so check the current documentation before you rely on this for anything that matters; the tool is a reminder, not the source of truth.

## Limits

Free block search works for both families, but an IPv6 search will not go wider than a million candidate blocks: a /32 asked for /64 subnets is four billion candidates, and that is a mistake in the question rather than something to grind through. It says so and asks for a longer prefix or a narrower parent.

An IPv6 block has no usable-host count, so the column says "IPv6 block" instead of a number. The number would be 2^64 and it would mean nothing.

The free block list only considers the allocations in the file. Anything allocated in reality but missing from the plan will be suggested as free, which is exactly the failure mode the tool is meant to catch, so keep the plan honest.

There is no notion of VLANs, routing domains or sites. Two allocations that overlap are reported as overlapping even if they sit in networks that never meet, and that is deliberate: an overlap that is harmless today is a merge or an acquisition away from being a real one.

## Tests

```
go test ./...
```

The parser tests cover both separators, notes, comments and bad input. The analysis tests cover a nested overlap and its address count, neighbouring blocks that must not be reported, an IPv6 overlap, free block search on a full and a partially used parent, an IPv6 search that skips the allocated blocks, a refused absurd IPv6 search, an impossible prefix length, the usable host count for /24 down to /32, and the provider reservation rules including an unknown provider.

## Licence

No licence yet. Open an issue if you want to use it and I will add one.
