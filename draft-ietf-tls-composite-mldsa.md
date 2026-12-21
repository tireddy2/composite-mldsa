---
title: "Use of Composite ML-DSA in TLS 1.3"
abbrev: "Use of Composite ML-DSA in TLS 1.3"
category: std

docname: draft-ietf-tls-composite-mldsa-latest
submissiontype: IETF
number:
date:
consensus: true
v: 3
area: "Security"
workgroup: "Transport Layer Security"

keyword:
 - ML-DSA
 - FIPS204
 - Composite

author:
 -
    fullname: Tirumaleswar Reddy
    organization: Nokia
    city: Bangalore
    region: Karnataka
    country: India
    email: "kondtir@gmail.com"
 -
    fullname: Timothy Hollebeek
    organization: DigiCert
    city: Pittsburgh
    country: USA
    email: "tim.hollebeek@digicert.com"
 -
    name: John Gray
    org: Entrust Limited
    abbrev: Entrust
    street: 2500 Solandt Road - Suite 100
    city: Ottawa, Ontario
    country: Canada
    code: K2K 3G5
    email: john.gray@entrust.com
 -
    fullname: Scott Fluhrer
    organization: Cisco Systems
    email: "sfluhrer@cisco.com"
 -
    fullname: Daniel Van Geest
    organization: CryptoNext Security
    email: "daniel.vangeest@cryptonext-security.com"

normative:
 RFC9846:
 RFC9847:
 RFC10073:
informative:
 RFC5246:
 RFC8017:
 RFC9794:
 FIPS204:
   title: "FIPS-204: Module-Lattice-Based Digital Signature Standard"
   target: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
   date: false
 BSI-TR-02102-1:
   title: "Cryptographic Mechanisms: Recommendations and Key Lengths, BSI TR-02102-1, Version 2026-01"
   target: https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.html
   author:
     - org: "Federal Office for Information Security (BSI)"
   date: 2026-01-23

--- abstract

Compositing the post-quantum ML-DSA signature with traditional signature algorithms provides protection against potential breaks or critical bugs in ML-DSA or the ML-DSA implementation. This document specifies how such a composite signature can be formed using ML-DSA with RSA-PKCS#1 v1.5, RSA-PSS, ECDSA, Ed25519, and Ed448 to provide authentication in TLS 1.3, including use in certificates.

--- middle

# Introduction

The advent of quantum computing poses a significant threat to current cryptographic systems. Traditional cryptographic algorithms such as RSA, Diffie-Hellman, DSA, and their elliptic curve variants are vulnerable to quantum attacks. During the transition to post-quantum cryptography (PQC), there is considerable uncertainty regarding the robustness of both existing and new cryptographic algorithms. While we can no longer fully trust traditional cryptography, we also cannot immediately place complete trust in post-quantum replacements until they have undergone extensive scrutiny and real-world testing to uncover and rectify potential implementation flaws.

Unlike previous migrations between cryptographic algorithms, the decision of when to migrate and which algorithms to adopt is far from straightforward. Even after the migration period, it may be advantageous for an entity's cryptographic identity to incorporate multiple public-key algorithms to enhance security.

Cautious implementers may opt to combine cryptographic algorithms in such a way that an attacker would need to break all of them simultaneously to compromise the protected data. These mechanisms are referred to as Post-Quantum/Traditional (PQ/T) Hybrids {{RFC9794}}.

One practical way to implement a hybrid signature scheme is through a composite signature algorithm. In this approach, the composite signature consists of two signature components, each produced by a different signature algorithm. A composite key is treated as a single key that performs a single cryptographic operation such as key generation, signing and verification by using its internal sequence of component keys as if they form a single key.

Certain jurisdictions are already recommending or mandating that PQC lattice schemes be used exclusively within a PQ/T hybrid framework. The use of composite schemes provides a straightforward implementation of hybrid solutions compatible with (and advocated by) some governments and cybersecurity agencies (for example, Section 5.3.4 of {{BSI-TR-02102-1}}).

ML-DSA {{FIPS204}} is a post-quantum signature scheme standardised by NIST. It is a module-lattice based scheme.

This memo specifies how a composite ML-DSA can be negotiated for authentication in TLS 1.3 via the "signature_algorithms" and "signature_algorithms_cert" extensions. Hybrid signatures provide additional safety by ensuring protection even if vulnerabilities are discovered in one of the constituent algorithms. For deployments that cannot easily tweak configuration or effectively enable/disable algorithms, a composite signature combining PQC signature algorithm with a traditional signature algorithm offers the most viable solution.

The rationale for this approach is based on the limitations of fallback strategies, in which a deployment switches to a PQC signature algorithm only after its traditional signature algorithm is compromised. The switch stops attackers from using forged traditional signatures, but leaves systems exposed until the transition to the PQC signature algorithm is complete, which can be slow in many environments. In contrast, using hybrid signatures from the start mitigates this issue, offering robust protection and encouraging faster adoption of PQC.

Further, zero-day vulnerabilities, where an exploit is discovered and used before the vulnerability is publicly disclosed, highlights this risk. The time required to disclose such attacks and for organizations to reactively switch to alternative algorithms can leave systems critically exposed. By the time a secure fallback is implemented, attackers may have already caused irreparable damage. Adopting hybrid signatures preemptively helps mitigate this window of vulnerability, ensuring resilience even in the face of unforeseen threats.

## Conventions and Terminology {#sec-terminology}

{::boilerplate bcp14+}

This document is consistent with the terminology defined in {{RFC9794}}. It defines composites as:

>   *Composite Cryptographic Element*:  A cryptographic element that
>      incorporates multiple component cryptographic elements of the same
>      type in a multi-algorithm scheme.

In this document, "composite ML-DSA" refers to a composite ML-DSA signature scheme as defined in {{RFC10073}}.

# ML-DSA SignatureSchemes

As defined in {{RFC9846}}, the SignatureScheme namespace is used for
the negotiation of signature schemes for authentication via the
"signature_algorithms" and "signature_algorithms_cert" extensions.
This document adds new SignatureScheme values for composite ML-DSA as follows.

~~~

enum {
  /* ECDSA-based Composite */
  mldsa44_ecdsa_secp256r1_sha256 (0x0A04),
  mldsa65_ecdsa_secp256r1_sha512 (0x0A05),
  mldsa65_ecdsa_secp384r1_sha512 (0x0A06),
  mldsa87_ecdsa_secp384r1_sha512 (0x0A07),
  mldsa87_ecdsa_secp521r1_sha512 (0x0A08),

  /* EdDSA-based Composite */
  mldsa44_ed25519_sha512 (0x0A09),
  mldsa65_ed25519_sha512 (0x0A0A),
  mldsa87_ed448_shake256 (0x0A0B),

  /* RSA-PKCS1-based Composite (for signature_algorithms_cert ONLY) */
  mldsa44_rsa2048_pkcs15_sha256 (0x0A0C),
  mldsa65_rsa3072_pkcs15_sha512 (0x0A0D),
  mldsa65_rsa4096_pkcs15_sha512 (0x0A0E),

  /* RSA-PSS-based Composite */
  mldsa44_rsa2048_pss_sha256 (0x0A0F),
  mldsa65_rsa3072_pss_sha512 (0x0A10),
  mldsa87_rsa3072_pss_sha512 (0x0A11),
  mldsa65_rsa4096_pss_sha512 (0x0A12),
  mldsa87_rsa4096_pss_sha512 (0x0A13)

} SignatureScheme;

~~~

Composite ML-DSA is treated as an opaque signature algorithm by TLS,
similar to Ed25519 and Ed448, which use the pure (non-prehashed) forms
specified in TLS 1.3 as "PureEdDSA" algorithms ({{Section 4.3.3 of RFC9846}}).
The SignatureScheme names defined in this document (for example, `mldsa44_ecdsa_secp256r1_sha256`)  mirror the algorithm names in {{RFC10073}} (for example, `id-MLDSA44-ECDSA-P256-SHA256`).
TLS implementors do not need to be aware of these internal details; for a full description of the composite algorithm construction, see Sections 3.2 and 3.3 of
{{RFC10073}}.

SignatureScheme names are used only as identifiers for negotiation and registry purposes and do not imply TLS-level processing semantics.

In composite ML-DSA schemes, the SignatureScheme name encodes the PQC component (for example, `mldsa44`), the traditional signature algorithm and curve (for example, `ecdsa_secp256r1`), and the internal prehash function (for example, `sha256`) used by the Composite ML-DSA algorithm prior to generating the individual component signatures, as defined in {{RFC10073}}. This identification is for algorithm selection and interoperability purposes only and does not imply any TLS-level
processing of the traditional component.

The explicit RSA key size (for example, RSA2048, RSA3072, or RSA4096) is included in the SignatureScheme name solely to uniquely identify the composite algorithm and to align with the composite algorithm definitions
in {{RFC10073}}.

Each entry specifies a unique combination of an ML-DSA parameter set (ML-DSA-44, ML-DSA-65, or ML-DSA-87, as defined in {{FIPS204}}) and a traditional signature algorithm. The mldsa* identifiers refer to the pure ML-DSA variants, not the prehashed variants (for example, HashML-DSA-44).

{{Sections 3.2 and 3.3 of RFC10073}} define a context string parameter for signing and verification using Composite ML-DSA. When Composite ML-DSA signature algorithms are used in TLS, the
context string MUST be empty. TLS already provides protocol-level domain separation by signing a protocol-specific context string together with the handshake transcript ({{Section 4.5.2 of RFC9846}}).

When a composite ML-DSA signature scheme defined in this document is negotiated, the TLS 1.3 CertificateVerify signing input constructed as specified in {{Section 4.5.2 of RFC9846}} is signed using the negotiated composite ML-DSA SignatureScheme, as specified in {{RFC10073}}.

Upon receipt of the CertificateVerify message, the peer MUST verify the signature over the locally constructed signing input using the negotiated composite ML-DSA SignatureScheme, in accordance with {{RFC10073}}.

When a composite ML-DSA SignatureScheme is negotiated, the end-entity certificate presented in the TLS handshake MUST contain a public key compatible with that SignatureScheme, as specified in {{RFC10073}}.

The schemes defined in this document MUST NOT be used in TLS 1.2 {{RFC5246}}. A peer that receives ServerKeyExchange or CertificateVerify message in a TLS 1.2 connection with schemes defined in this document MUST abort the connection with an illegal_parameter alert.

# Signature Algorithm Restrictions

TLS 1.3 removed support for RSASSA-PKCS1-v1_5 {{RFC8017}} in CertificateVerify messages, opting for RSASSA-PSS instead. Similarly, this document restricts the use of the composite signature algorithms mldsa44_rsa2048_pkcs15_sha256, mldsa65_rsa3072_pkcs15_sha512, and mldsa65_rsa4096_pkcs15_sha512 algorithms, defined
in {{RFC10073}}, to the "signature_algorithms_cert" extension. These composite signature algorithms MUST NOT be used with the "signature_algorithms" extension. These values refer solely to signatures which appear in certificates (see {{Section 4.5.1.2 of RFC9846}}) and are not defined for use in signed TLS handshake messages.

A peer that receives a CertificateVerify message indicating the use of the RSASSA-PKCS1-v1_5 algorithm as one of the component signature algorithms MUST terminate the connection with a fatal illegal_parameter alert.

# Selection Criteria for Composite Signature Algorithms

The composite signatures specified in this document are a restricted set of cryptographic pairs, chosen from the intersection of two sources:

* The composite algorithm combinations defined in {{RFC10073}}, which specify both PQC and traditional signature algorithms.
* The recommended traditional signature algorithms listed in TLS 1.3.

By limiting algorithm combinations to those defined in both {{RFC10073}} and TLS 1.3, this specification uses only traditional signature algorithms that are marked Recommended = "Y" for TLS 1.3.

Future updates to this specification may introduce additional algorithm pairs as standards evolve, subject to the same inclusion criteria.

{{Section 10.4 of RFC10073}} provides guidance for limiting the number of composite algorithms an implementation supports.


## Mapping TLS SignatureSchemes to Composite ML-DSA

The following table provides a mapping between the TLS `SignatureScheme`
identifiers defined in this document and the corresponding composite
algorithm identifiers defined in {{RFC10073}}.

| TLS SignatureScheme             | Composite ML-DSA Algorithm Name          |
|--------------------------------|-------------------------------------------|
| mldsa44_ecdsa_secp256r1_sha256 | id-MLDSA44-ECDSA-P256-SHA256              |
| mldsa65_ecdsa_secp256r1_sha512 | id-MLDSA65-ECDSA-P256-SHA512              |
| mldsa65_ecdsa_secp384r1_sha512 | id-MLDSA65-ECDSA-P384-SHA512              |
| mldsa87_ecdsa_secp384r1_sha512 | id-MLDSA87-ECDSA-P384-SHA512              |
| mldsa87_ecdsa_secp521r1_sha512 | id-MLDSA87-ECDSA-P521-SHA512              |
| mldsa44_ed25519_sha512         | id-MLDSA44-Ed25519-SHA512                 |
| mldsa65_ed25519_sha512         | id-MLDSA65-Ed25519-SHA512                 |
| mldsa87_ed448_shake256         | id-MLDSA87-Ed448-SHAKE256                 |
| mldsa44_rsa2048_pss_sha256     | id-MLDSA44-RSA2048-PSS-SHA256             |
| mldsa65_rsa3072_pss_sha512     | id-MLDSA65-RSA3072-PSS-SHA512             |
| mldsa87_rsa3072_pss_sha512     | id-MLDSA87-RSA3072-PSS-SHA512             |
| mldsa65_rsa4096_pss_sha512     | id-MLDSA65-RSA4096-PSS-SHA512             |
| mldsa87_rsa4096_pss_sha512     | id-MLDSA87-RSA4096-PSS-SHA512             |
| mldsa44_rsa2048_pkcs15_sha256   | id-MLDSA44-RSA2048-PKCS15-SHA256         |
| mldsa65_rsa3072_pkcs15_sha512   | id-MLDSA65-RSA3072-PKCS15-SHA512         |
| mldsa65_rsa4096_pkcs15_sha512   | id-MLDSA65-RSA4096-PKCS15-SHA512         |


# Operational Considerations

Composite ML-DSA need not be discontinued immediately once
Cryptographically Relevant Quantum Computers (CRQCs) arrive, because it
remains EUF-CMA secure as long as ML-DSA is EUF-CMA secure
({{Section 9.2.1 of RFC10073}}). Deployments can migrate to pure
post-quantum authentication in a planned, phased manner rather than as
an emergency, as discussed in {{?I-D.ietf-uta-pqc-app}}.

# Security Considerations

The security considerations in {{Section 9 of RFC10073}} apply to this
document.

Component keys of a composite key MUST NOT be reused in single-algorithm contexts or in other composite keys ({{Sections 3.1 and 9.3 of RFC10073}}).

The traditional signature algorithms used in this document provide existential unforgeability under chosen-message attack (EUF-CMA), which is sufficient for TLS authentication.

Composite ML-DSA does not provide strong unforgeability under chosen-message attack (SUF-CMA) against quantum adversaries, and the composites that use ECDSA do not provide SUF-CMA even against classical adversaries ({{Section 9.2.2 of RFC10073}}). {{Section 1.3 of RFC10073}} states that Composite ML-DSA is NOT RECOMMENDED for applications where EUF-CMA has not been shown to be acceptable. TLS 1.3 server and client authentication requires only EUF-CMA security of the signature scheme. Each CertificateVerify signs a transcript unique to the connection, and the peer verifies that signature once, during the handshake. A second valid signature over an already signed transcript cannot authenticate any other TLS connection.

Continuing to accept traditional authentication once CRQCs are available, or once classical cryptanalysis breaks a traditional algorithm, exposes both peers. A client that accepts server authentication using a traditional certificate, or a server that accepts client authentication using a traditional certificate, remains vulnerable even if it also supports composite or post-quantum authentication. An attacker can then forge signatures for the traditional public key in the peer's certificate, for example by deriving the corresponding private key, and impersonate that peer. For example, an attacker can become an on-path attacker, such as by spoofing DNS responses, and authenticate using the compromised key. No certificate forgery is required. The same applies to any traditional signature in the certificate chain: an attacker that derives a CA's private key can issue certificates for any name, including for a server that has already migrated to a composite certificate if a traditional CA is still trusted by the client. Once a traditional algorithm is broken, by a CRQC or by classical cryptanalysis, a relying party needs to reject stand-alone signatures that use that algorithm, in CertificateVerify and in the certificate chain.

While broader deployment of composite or post-quantum certificates will reduce this exposure, clients remain vulnerable unless stricter authentication continuity policies are enforced. A coordinated "flag day" in which all traditional-only certificates are simultaneously phased out is unlikely due to real-world deployment constraints. {{?I-D.sheffer-tls-pq-hsts}} addresses this deployment challenge by allowing a server to signal that clients require post-quantum authentication on subsequent connections, preventing fallback to traditional-only authentication.

The same concern applies in the other direction. A relying party that accepts both a composite ML-DSA scheme and any stand-alone ML-DSA scheme, in CertificateVerify or anywhere in the certificate chain, can be downgraded to stand-alone ML-DSA if ML-DSA is broken, defeating the composite's protection. This downgrade would be harmless only if ML-DSA were fully trusted on its own, but composite authentication is used precisely because it is not. Preventing downgrade is a matter of relying-party policy: not accepting stand-alone ML-DSA where the composite's protection is required.

## Deprecation of a Traditional Component

At the time of writing, concerns have been raised about the long-term
security of 256-bit elliptic curves, although no practical attack has
been published.

If a traditional algorithm used by a SignatureScheme in this document
is deprecated, that SignatureScheme can be marked Recommended = "D"
using the procedure in {{Section 3 of RFC9847}}. Deployments that
require a traditional component with a higher security level can use
the composites with P-384, P-521, Ed448, or RSA-PSS with 3072-bit or
larger keys.

# IANA Considerations

This document requests new entries to the TLS SignatureScheme registry,
according to the procedures in {{Section 13 of RFC9847}}.


| Value  | Description                              | Recommended | Reference      |
|--------|------------------------------------------|-------------|----------------|
| 0x0A04 | mldsa44_ecdsa_secp256r1_sha256           | N           | This document. |
| 0x0A05 | mldsa65_ecdsa_secp256r1_sha512           | N           | This document. |
| 0x0A06 | mldsa65_ecdsa_secp384r1_sha512           | N           | This document. |
| 0x0A07 | mldsa87_ecdsa_secp384r1_sha512           | N           | This document. |
| 0x0A08 | mldsa87_ecdsa_secp521r1_sha512           | N           | This document. |
| 0x0A09 | mldsa44_ed25519_sha512                   | N           | This document. |
| 0x0A0A | mldsa65_ed25519_sha512                   | N           | This document. |
| 0x0A0B | mldsa87_ed448_shake256                   | N           | This document. |
| 0x0A0C | mldsa44_rsa2048_pkcs15_sha256            | N           | This document. |
| 0x0A0D | mldsa65_rsa3072_pkcs15_sha512            | N           | This document. |
| 0x0A0E | mldsa65_rsa4096_pkcs15_sha512            | N           | This document. |
| 0x0A0F | mldsa44_rsa2048_pss_sha256               | N           | This document. |
| 0x0A10 | mldsa65_rsa3072_pss_sha512               | N           | This document. |
| 0x0A11 | mldsa87_rsa3072_pss_sha512               | N           | This document. |
| 0x0A12 | mldsa65_rsa4096_pss_sha512               | N           | This document. |
| 0x0A13 | mldsa87_rsa4096_pss_sha512               | N           | This document. |

## Restricting Composite Signature Algorithms to the signature_algorithms_cert Extension

IANA is requested to add a footnote indicating that the mldsa44_rsa2048_pkcs15_sha256, mldsa65_rsa3072_pkcs15_sha512, and mldsa65_rsa4096_pkcs15_sha512 algorithms are defined exclusively for use with the signature_algorithms_cert extension and are not intended for use with the signature_algorithms extension.

--- back

# Rationale for a Dedicated TLS Specification (to be removed before publication)
{:numbered="false"}

While it might appear sufficient to allocate SignatureScheme code points for composite ML-DSA without a dedicated TLS specification, doing so would leave critical TLS-specific decisions unresolved and risk interoperability failures:

- {{RFC10073}} defines a context string parameter for signing and verification but does not fix its value for TLS; implementations could make different choices, causing signature verification failures.
- RSASSA-PKCS1-v1_5-based composite schemes must be restricted to the `signature_algorithms_cert` extension and must not appear in CertificateVerify messages; this restriction cannot be inferred from code point registration alone.
- Composite ML-DSA must not be used in TLS 1.2.
- {{RFC10073}} defines a larger set of composite combinations; a TLS specification is needed to define the restricted subset compatible with TLS 1.3.

# Implementation Complexity Considerations (to be removed before publication)
{:numbered="false"}

A concern has been raised that composite signatures introduce significant API complexity for TLS implementations. This concern does not apply at the TLS layer. From the TLS perspective, a composite key is treated as a single opaque key, identical in handling to any other signature algorithm. The internal decomposition of a composite key into its ML-DSA and traditional component keys is entirely the responsibility of the underlying cryptographic library, not of the TLS implementation. A TLS implementation that supports composite ML-DSA need only handle the negotiated code points and invoke the crypto engine accordingly; the composite construction is invisible above that boundary.

Furthermore, the cryptographic library implementing composite ML-DSA can be shared across multiple protocol stacks, including IPsec, JOSE, SSH, and others, meaning the implementation effort is incurred once and benefits multiple protocols. This makes the effective per-protocol cost of supporting composite ML-DSA minimal.

# Acknowledgments
{:numbered="false"}

Thanks to Bas Westerbaan, Alicja Kario, Ilari Liusvaara, Dan Wing, Yaron Sheffer, Samuel Lee, Eric Rescorla, Sean Turner, Martin Thomson, John Mattsson, Viktor Dukhovni, Muhammad Usama Sardar, Simon Josefsson, Thomas Bellebaum, Guilin Wang, Valery Smyslov, Chase Abbott, and Michael P1 for the discussion and comments.
