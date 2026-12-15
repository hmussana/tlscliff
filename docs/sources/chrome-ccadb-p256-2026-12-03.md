# Chrome Root Program — P-256 CA distrust (CCADB)

- **Source URL:** https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
- **Publisher:** Chrome Root Program
- **Date:** 2026-12-03
- **Retrieved:** 2026-12-09
- **Status:** primary announcement (mailing list)

## Excerpt (paraphrase + quoted facts)

Starting at 00:00:00 UTC on March 15, 2027, Chrome plans to block TLS server authentication certificates that chain to a root in the Chrome Root Store if any CA certificate in the chain has an ECDSA P-256 (secp256r1) key. Chrome expects to enforce this in version 164 and higher.

Quoted points used by tlscliff:

- The change applies to all certificates, regardless of when they were issued or when they expire.
- Subscriber (leaf) keys are not affected at this time. A leaf with a P-256 key continues to work if no CA certificate in its chain uses P-256.
- As of December 2, 2026, approximately 330 subordinate CA certificates and 3 roots in the Chrome Root Store use P-256.
- A 90-day certificate issued from a P-256 CA on or after December 15, 2026 will still be valid on March 15, 2027 and will stop working in Chrome before it expires.
- Chrome may move the date earlier or restrict additional algorithms as new information emerges.

## Use in tlscliff

Rule `chrome-p256-ca-distrust` treats this as `lifecycle: announced` with `effective_at: 2027-03-15T00:00:00Z`.
