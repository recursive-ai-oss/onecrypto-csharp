# Finite-field Diffie-Hellman

Normative notes for `FiniteFieldDiffieHellman` and `FiniteFieldDhGroup` in `RecursiveAI.OneCrypto.Primitives`. The .NET base class
library has no finite-field Diffie-Hellman; SSH (`diffie-hellman-group*`, group exchange) needs it.

## Groups

| Member | Bits | Number | Source |
|---|---|---|---|
| `LegacyModp768` | 768 | 1 | RFC 2409 section 6.1 |
| `LegacyModp1024` | 1024 | 2 | RFC 2409 section 6.2 (SSH's `diffie-hellman-group1-sha1`, RFC 4253 section 8.1) |
| `Modp1536` | 1536 | 5 | RFC 3526 section 2 |
| `Modp2048` ... `Modp8192` | 2048, 3072, 4096, 6144, 8192 | 14 to 18 | RFC 3526 sections 3 to 7 (RFC 8268 names them for SSH) |
| `FromSafePrime(p, g)` | 2048 to 8192 | none | the caller, or the peer in group exchange (RFC 4419) |

The 768-bit and 1024-bit groups are reachable only through the members whose names say `Legacy`. All named groups use generator 2.
The tests recompute every prime from the formula in its RFC.

## What is checked about a caller-supplied group

| Check | |
|---|---|
| modulus size 2048 to 8192 bits | the upper limit is applied to the byte length before any arithmetic |
| modulus is 11 modulo 12 | necessary for a safe prime above 7: odd, and neither p nor q = (p-1)/2 divisible by 3 |
| generator in [2, p-2] | |

**Primality is not tested.** Neither p nor q is checked to be prime. A probabilistic safe-prime test with a meaningful error bound
costs hundreds of full-size exponentiations (seconds to minutes at these sizes), far more than the exchange it protects, and a
hostile server could use that to burn a client's CPU. The consequences of accepting a composite or unsafe modulus are a guessable
shared secret and leaked bits of the private exponent. So a group must come from a party that is trusted with the shared secret
anyway, inside a protocol that authenticates it: in SSH group exchange the server's host key signs p and g into the exchange hash, so
an attacker in the middle cannot substitute a group, and the server knows the shared secret by right. Each key pair is used once,
so nothing about a later exchange leaks.

The group's cost is bounded by the 8192-bit limit. Preparing a group is cheap; one exponentiation at 8192 bits with a 512-bit
exponent takes tens of milliseconds (see Speed).

## Private exponents

The default is 512 bits, above twice the security strength of every group here (at most 200 bits, NIST SP 800-56A Rev. 3
Appendix D). The shortest accepted is 224 bits for 2048-bit groups, 256 for 3072, 304 for 4096, 352 for 6144 and 400 for 8192 (160
below 2048 bits); the longest is the modulus size less 2. SSH asks for an exponent at least twice as long as the longest key
derived from the exchange (RFC 4419 section 6.2), so an SSH implementation passes 1024 when a key is 512 bits long.

## Public values and shared secrets

- A peer value outside [2, p-2] throws `FiniteFieldDhPublicKeyException`. This is the partial public-key validation of SP 800-56A
  Rev. 3 section 5.6.2.3.2; RFC 4419 section 3 allows the slightly wider [1, p-1]. The full check, y^q = 1, is not made.
- A shared secret of 0, 1 or p-1 (SP 800-56A Rev. 3 section 5.7.1.1) throws the same exception. A safe-prime group never yields one.
- Values are big-endian. Leading zero bytes of an input are ignored. Public values and shared secrets are written at the full modulus
  size, leading zeros included.

## Constant time

- The private exponent is used only by a fixed 4-bit window exponentiation: four squarings and one multiplication for every window
  of the exponent buffer, zero windows included; the table entry is chosen by reading all sixteen under a mask. Multiplication is
  Montgomery multiplication on fixed-width limbs, with carries from bit operations and a masked final subtraction.
- The number of steps depends only on the modulus size and the exponent length, both public. `BigInteger` is used only on public
  values (group parameters and peer public values).
- The exponent is in a pinned buffer zeroed on `Dispose`; the window table and the result limbs are zeroed after each call. A
  garbage-collected runtime cannot guarantee that no other copy exists.
- A protocol that strips leading zeros from the shared secret before hashing it (SSH's `mpint`) makes the hash's time depend on how
  many there are. The Raccoon attack needs a key pair that is reused; use a new one for every exchange.

Our timing tests found no difference on arm64 (Apple M2): two passes of 200,000 measurements per target at 2048 bits; at 20,000,
which can miss a smaller difference, two passes at 3072 and 4096 bits, at 6144 bits two passes for the secret-exponent target and
one for its variant and control, and one pass at 8192 bits. x64 has only an earlier indicative run at 2048 bits
([timing.md](timing.md)). This is test evidence, not a proof.

## Checks

- The named primes against their RFC formulas.
- Exponentiation against `BigInteger.ModPow` on every named group.
- Agreement with OpenSSL (`pkeyutl -derive`, both sides deriving from the other's public value) on every named group, on the
  ffdhe2048 to ffdhe8192 primes of RFC 7919 passed as caller-supplied groups, and on a 2080-bit safe prime.
- The refusals above.

## Speed

One shared-secret computation with a 512-bit private exponent, against BouncyCastle 2.7.0 (whose arithmetic is not constant time)
with the same exponent. **Indicative only:** a shared, loaded Linux x64 host (AMD Ryzen 9 7950X3D, 4 cores of it, load average 9 to
15), .NET 10.0.403, short BenchmarkDotNet run (`FiniteFieldDhRows`).

| Group | Ours | BouncyCastle | Ratio |
|---|---|---|---|
| 2048 (14) | 2.01 ms | 2.84 ms | 0.71 |
| 4096 (16) | 7.69 ms | 11.94 ms | 0.64 |
| 8192 (18) | 32.9 ms | 46.6 ms | 0.71 |
