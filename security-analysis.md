# Security Analysis: Composite ML-DSA in TLS 1.3

This note accompanies draft-ietf-tls-composite-mldsa. It examines the
signature security properties defined in [BUFF] and the hybrid
signature properties defined in [RFC9955], and states, for each one,
whether TLS 1.3 authentication depends on it. Section 5 defines the
scope of the analysis.

## 1. Composite ML-DSA Construction

A composite ML-DSA signature is a pair (s1, s2). s1 is an ML-DSA
signature and s2 is a traditional signature (RSA, ECDSA, or EdDSA),
both computed over

    M' = Prefix || Label || len(ctx) || ctx || PH(M)

as defined in Section 2.2 of [RFC10073]. The composite public key is
(pk1, pk2). Verification succeeds only if both s1 and s2 verify.

* Prefix is a fixed string common to all composite signatures. It
  separates composite signing from single-algorithm signing, so a
  component signature stripped from a composite does not verify as a
  single-algorithm signature on M (Sections 9.2.3 and 9.4 of
  [RFC10073]).
* Label identifies the specific composite algorithm and binds the
  signature to it (Section 2.2 of [RFC10073]). The ML-DSA component
  also uses Label as its context string.

## 2. How TLS 1.3 Uses Signatures

* **CertificateVerify.** The signature covers 64 octets of 0x20, a
  context string ("TLS 1.3, server CertificateVerify" or "TLS 1.3,
  client CertificateVerify"), a zero octet, and
  Transcript-Hash(Handshake Context, Certificate) (Section 4.5.2 of
  [RFC9846]). The Certificate message carries the signer's public key,
  so the signed content binds the key. The transcript includes the
  ClientHello and ServerHello random values and ephemeral key shares,
  so it is unique to the connection. The SignatureScheme is negotiated
  in the handshake: it must be one the peer offered in
  "signature_algorithms" and must match the public key in the X.509
  certificate.
* **Verification.** The peer verifies a CertificateVerify signature
  once, in the handshake or in a post-handshake authentication
  exchange. Each post-handshake exchange signs a different transcript,
  because its CertificateRequest carries a certificate_request_context
  that is unique within the connection, which prevents replay of a
  client CertificateVerify (Section 4.4.2 of [RFC9846]).
* **Security proof.** For authentication, the TLS 1.3 full handshake
  proof relies on EUF-CMA security of the signature scheme, together
  with collision resistance of the transcript hash (Theorem 5.2 of
  [DFGS21]). The proof does not cover post-handshake
  authentication.

## 3. Property-by-Property Analysis

### 3.1 EUF-CMA

An attacker cannot produce a valid signature on a message that was not
signed.

* ML-DSA: provided. [FIPS204]
* Composite ML-DSA: provided if at least one component is EUF-CMA
  secure and PH is collision resistant (Section 9.2.1 of [RFC10073]).
* TLS 1.3: required. It is the only signature property the handshake
  proof uses [DFGS21].

### 3.2 SUF-CMA

An attacker cannot produce a new valid signature, even on a message
that was already signed.

* ML-DSA: provided. [FIPS204]
* Composite ML-DSA: not provided (Section 9.2.2 of [RFC10073]).
* TLS 1.3: not required. A second valid signature over an already
  signed transcript cannot authenticate any other connection, because
  every connection has a unique transcript. ECDSA, which is mandatory
  to implement in the absence of an application profile (Section 9.1
  of [RFC9846]), does not provide SUF-CMA either.

### 3.3 Exclusive Ownership (S-CEO, S-DEO, M-S-UEO)

S-CEO and S-DEO: a signature produced by the legitimate key holder
cannot be made to verify under a different public key, for the same
message (S-CEO) or a different message (S-DEO). M-S-UEO: no signature
verifies under two distinct public keys, even keys the attacker
generated.

TLS 1.3 is not affected by such a key. In CertificateVerify, the signed
content contains the Certificate message with the signer's public key.
Presenting a different key changes the transcript, so the signature no
longer verifies. This holds even if the attacker holds the private key
for the different public key it presents; it does not need, and does
not have, the legitimate signer's private key. PKIX certification
path validation (Section 6 of [RFC5280]) independently determines
whether the presented certificate is trusted.

### 3.4 Message-Bound Signatures (MBS)

Message binding means one signature cannot verify for two different
messages under any public key, including one the attacker generated.

TLS 1.3 does not rely on MBS. The peer computes the transcript itself
and verifies the signature only against it.

### 3.5 Non-Resignability (NR)

Non-resignability means an attacker who sees a signature, but not the
signed message, cannot produce a valid signature on that message under
a new key.

TLS 1.3 is not affected. The signed content contains the Certificate
message, so a signature under a new key would require a different
transcript.

## 4. Hybrid Signature Properties (RFC 9955)

* Hybrid unforgeability (Section 1.3.1.1 of [RFC9955]): provided.
  Composite ML-DSA is EUF-CMA secure if either component is (Section
  9.2.1 of [RFC10073]). This is the property TLS 1.3 requires.
* Non-separability (Sections 1.3.3 and 1.3.4 of [RFC9955]): weak
  non-separability for both components (Section 9.2.3 of [RFC10073]).
  A stripped component is not accepted as a single-algorithm
  CertificateVerify: it was signed over M', not over the
  CertificateVerify content the peer expects.

## 5. Scope

This analysis applies only to CertificateVerify signatures in TLS 1.3.
For post-handshake authentication, it relies on the uniqueness of
certificate_request_context (Section 4.4.2 of [RFC9846]).

## References

* [BUFF] C. Cremers, S. Duezlue, R. Fiedler, M. Fischlin, C. Janson,
  "BUFFing signature schemes beyond unforgeability and the case of
  post-quantum signatures", IEEE S&P 2021.
  https://eprint.iacr.org/2020/1525
* [DFGS21] B. Dowling, M. Fischlin, F. Guenther, D. Stebila, "A
  Cryptographic Analysis of the TLS 1.3 Handshake Protocol", Journal
  of Cryptology 34, 2021. https://eprint.iacr.org/2020/1044
* [FIPS204] NIST, "Module-Lattice-Based Digital Signature Standard",
  FIPS 204, August 2024.
* [RFC5280] RFC 5280, Internet X.509 Public Key Infrastructure
  Certificate and Certificate Revocation List (CRL) Profile.
  https://www.rfc-editor.org/rfc/rfc5280
* [RFC9846] RFC 9846, The Transport Layer Security (TLS) Protocol
  Version 1.3. https://www.rfc-editor.org/rfc/rfc9846
* [RFC9955] RFC 9955, Hybrid Signature Spectrums.
  https://www.rfc-editor.org/rfc/rfc9955
* [RFC10073] RFC 10073, Composite ML-DSA.
  https://www.rfc-editor.org/rfc/rfc10073
