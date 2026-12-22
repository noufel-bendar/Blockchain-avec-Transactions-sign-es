# Why EdDSA Avoids the ECDSA Nonce-Reuse Attack (and Side-Channel Considerations)

In classical randomized ECDSA, every signature relies on a fresh, unpredictable nonce `k` drawn from an external CSPRNG. If that entropy source ever repeats `k` (or leaks even a few biased bits per signature, as illustrated in `attacks/nonce_reuse.py` and `attacks/biased_nonce.py`), the signing equations form a linear system modulo the group order `n` that immediately reveals the private key `d`.

**EdDSA (`Ed25519`) eliminates this failure mode structurally** by deriving its nonce deterministically from the secret key and the message itself:

$$r = \operatorname{SHA-512}(\text{prefix} \| M) \bmod \ell,$$

where `prefix` is the upper 32 bytes of `SHA-512(seed)`. Because `r` depends on neither a runtime random number generator nor external entropy:

1. Signing two *different* messages `M1 != M2` produces two pseudo-randomly independent nonces `r1 != r2` (by collision/PRF security of SHA-512), so the `r`-reuse algebra cannot occur.
2. Signing the *same* message `M` twice produces the exact same `(R, S)`, which carries zero additional information beyond the first signature.

Deterministic derivation does introduce one residual physical threat: **fault injection**. If an attacker can induce a computational fault during one of two signings of the same message `M` (after `R = rB` is computed identically, corrupting only `k` or `S`), the resulting pair `(R, S)` and `(R, S')` shares `r` with distinct challenges, allowing algebraic recovery of the secret scalar `a` — mirroring ECDSA nonce reuse.

### Constant-Time Implementation and Side Channels

Eliminating RNG failures does not by itself guarantee side-channel safety. Both schemes require careful constant-time engineering in real-world deployments:

- **Branching in curve arithmetic:** Short Weierstrass affine formulas (`secp256k1`) require special-case branches for identity, inverses, and doubling, whereas twisted Edwards (`Ed25519`) uses a **complete, unified** addition law with zero exceptional branches — dramatically reducing branch-based timing and power leakage.
- **Scalar multiplication:** A naive double-and-add loop leaks scalar bits via conditional additions and timing differences. Production implementations use fixed-length clamped scalars (built into Ed25519's key derivation) together with constant-time execution patterns such as the Montgomery ladder or double-and-add-always with masked conditional swaps.
- **Runtime limitation in this project:** Python's arbitrary-precision `int` arithmetic and branching loops are **not** constant-time. Consequently, both `crypto/ecdsa.py` and `crypto/eddsa.py` are suitable for study and protocol verification, whereas hardened deployments rely on constant-time C, Rust, or assembly libraries (e.g., `libsecp256k1`, `libsodium`).
