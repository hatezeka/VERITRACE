# Cloud corrective handoff

C0 is published at e72b5014fff07f8dd596db0ebe5c45edf59fc9bc. Its product tree is fe4268b5aee49c1cf05f889644c92ba9334527e2. Migration 0013 remains the original Cloud vault migration, and 0014 adds shared login accounting.

P18 before-fix reproduction observed exact synthetic plaintext in both staging paths despite an active laboratory vault key. Both staging files used mode 0600 inside mode 0700 directories. Each observation covered at least 50 milliseconds under the controlled pause, with encrypted publication and successful exact-byte readback. The files were removed after successful publication. The diagnostic also checked explicit abort cleanup for HTTP intake. See the qualification JSON for the measured lower bounds.

Cloud owns the correction in product/src/veritrace/storage.py and product/src/vt_mec06/vault_io.py. Preserve domain ownership, bounded upload handling and the authenticated content readback. Reproduce before fixing and demonstrate that the temporary write path no longer contains plaintext, including abort and interrupted publication cases. PD-04 remains open.

Codex retains P35 general API request accounting and the Envelope middleware, P33 incident console integration, and cumulative publication. Product NLP remains gated on durable integration and R7/RL-08. AUTH-01 has been unused while the retained genuine services are stopped. The C0 signer-free read-only restore verified the original package without replacing its evidence.
