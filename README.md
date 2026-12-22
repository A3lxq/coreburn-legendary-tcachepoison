# Fenwick Systems -- coreburnd (legendary/tcachepoison build)

![banner](banner.jpeg)

**Difficulty: Legendary tier.** The seventh box of **Coreburn**, an
8-tier binary-exploitation/pwn ladder -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, auditing "Fenwick Systems," a legacy C-services vendor that
never modernized, one network service per tier, mitigations toggled
on deliberately as the ladder climbs.

This box: glibc tcache poisoning. `ALLOC`/`FREE`/`WRITE`/`LEAK`
manage up to four heap "note" slots. `WRITE` never checks whether a
slot has already been `FREE`d -- and a freed chunk's own former user
data is exactly where glibc's tcache stores its (safe-linking
obfuscated) free-list bookkeeping. Write into a freed slot and
you're editing that bookkeeping directly: forge the encoded `next`
pointer to point at `g_dispatch` (an ordinary writable function
pointer in `.data`), and the next same-size allocation after that
hands back memory living at `g_dispatch` itself -- `malloc()`
returning an address the attacker chose, not one a real allocation
would ever occupy. A `WRITE` into that "chunk" is a write straight to
the dispatch pointer. 10 real scoring flags, no decoys.

**Mitigations compiled into this build:** NX, canary, PIE, and now
**full RELRO** (`-z relro -z now`, eager GOT binding). Full RELRO
makes the GOT read-only before `main()` ever runs -- a real,
meaningful hardening step. It's also aimed at exactly one thing: the
dynamic-linker's own relocation tables. `g_dispatch` is an ordinary
programmer-defined global in plain `.data`; RELRO was never going to
touch it, and this tier's whole design deliberately routes around
the GOT rather than through it.

**How the leak works without touching the write primitive at all.**
`STAT` prints `g_dispatch`'s current value -- its default is
`default_dispatch`'s own address, a PIE-relative code pointer,
giving the PIE base exactly the way tier 6's `STAT` did. `LEAK <idx>`
separately discloses a slot's own heap address, needed because
safe-linking encodes tcache's `next` field as
`(chunk_address >> 12) XOR target` -- without knowing the freed
chunk's own address, the forged pointer can't be built at all.
`g_dispatch`'s static offset (and `default_dispatch`'s, and
`win_shell`'s) are read straight from the downloaded binary via `nm`,
same as earlier tiers' PIE-relative targets.

> "WRITE never checks whether a slot has already been FREEd. A freed
> slot's own memory still holds glibc's tcache bookkeeping; write
> into it and you're editing the allocator's own free list." — see
> [`STORY.md`](STORY.md) for the full case file.

## The service

Connect with `nc <host> <port>`. Commands:

- `HELP` -- usage text.
- `ALLOC <idx 0..3> <size 24..120>` -- allocate a note into a slot.
- `WRITE <idx> <len>\n<data>` -- write up to that note's own
  allocated size into it. Works even if the slot was already `FREE`d
  -- the actual bug.
- `FREE <idx>` -- release a note's memory.
- `LEAK <idx>` -- print a note's own heap address.
- `STAT` -- print `g_dispatch`'s current value.
- `DISPATCH` -- call through `g_dispatch`, whatever it currently
  points at.

The compiled service binary (with your deployment's own flag 2 already
patched in) is downloadable read-only from the second exposed port,
e.g. `GET /coreburnd`.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/coreburnd.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/coreburn-legendary-tcachepoison/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/coreburn-legendary-tcachepoison:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7607:7607 -p 7707:7707 \
    ctf-boxes/coreburn-legendary-tcachepoison:latest
```

`docker/exploit_test.py <port>` is a reference solve script: it reads
`default_dispatch`/`win_shell`/`g_dispatch`'s static offsets from the
downloaded binary itself (never hardcoded), leaks the PIE base via
`STAT` and a slot's own address via `LEAK`, forges the safe-linking
encoded `next` pointer, and drives the full intended path (free →
poison → reclaim at `&g_dispatch` → forged handler → `DISPATCH` →
spawned shell → OS-foothold chain) end to end against a running
instance.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
