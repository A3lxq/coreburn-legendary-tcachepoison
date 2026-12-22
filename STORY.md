# Case File 7: coreburnd, and the allocator believed it

Unit seven is the first case where Dax Oyelaran doesn't just find the
bug -- for a long afternoon, the bug almost finds a way to look like
a false lead instead. The write-after-free is simple enough: `WRITE`
never asks whether a slot has already been handed back. What isn't
simple is convincing `malloc()` of anything useful once you're
sitting on that primitive, because the allocator's own bookkeeping
for a freed chunk isn't plaintext -- it's obfuscated against exactly
this kind of forgery, every stored pointer masked against the
chunk's own address so a blind guess gets nothing.

It isn't blind. The service hands out that same address for free,
same as it always has. Dax starts to understand, writing the note
line by line, that "safe linking" was never designed to stop someone
who's allowed to ask the chunk where it lives. It stops someone who
has to guess. This service doesn't make anyone guess.

The allocator doesn't verify where its own free list points -- that
check was never part of the design, because verifying it would mean
walking memory it has no business reading just to decide whether to
trust itself. So it doesn't. It trusts the list. Fenwick's full RELRO
locks the one table on this binary that was always going to get
locked. Nobody ever promised the allocator's own free list would get
the same treatment, and nobody at Fenwick seems to have noticed that
was the louder promise to have made.
