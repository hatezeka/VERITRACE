# rfc8785 substitute (F01 test tooling, NOT the rfc8785 0.1.4 package)

`rfc8785.py` is a byte-identical copy of the product's MEC03 substitute serializer
`product/src/veritrace_math/_jcs_serializer.py` (feature/veritrace-mec05-forensics-provenance-custody @ ce48938,
SHA-256 recorded in `F01_SOURCE_IDENTITY_LEDGER.json`). It is placed on `sys.path` as `rfc8785` only so that the
unchanged reference `veritrace_math.jcs` can import in a workspace where the pinned `rfc8785==0.1.4` cannot be
installed. Every F01 result produced with it carries `JCS_BACKEND = veritrace_math._jcs_serializer/1`.
The genuine `rfc8785==0.1.4` package was NOT exercised by F01.
