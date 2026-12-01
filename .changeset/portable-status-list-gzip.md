---
'@helixid/core': patch
---

Status lists encode the same on every platform: the gzip header's OS byte is set to 255 ("unknown") instead of
the machine's (3 on Linux, 19 on macOS), so a list and its signature no longer depend on where it was made. The
generated fixtures are regenerated. Decoding is unchanged; lists encoded before still read.
