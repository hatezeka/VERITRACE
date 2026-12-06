"""Indicator validation tests. Expected values are written by hand or computed by independent oracles
(``ipaddress`` formatting of generated integers, Python string slicing), never by the extractor."""
import ipaddress
import socket

import pytest
from hypothesis import given, settings, strategies as st

from veritrace_b02.indicators import extract_indicators, refang, validate_domain


def acc(text, **k):
    a, _ = extract_indicators(text, **k)
    return [(i.type, i.surface, i.normalized, i.state) for i in a]


def rej(text):
    _, r = extract_indicators(text)
    return [(i.type, i.surface, i.reasons[0]) for i in r]


ORACLE = [
    ("Beacon to 8.8.8.8.", [("IPV4", "8.8.8.8", "8.8.8.8", "VALID")]),
    ("seen at 203.0.113[.]7, then", [("IPV4", "203.0.113[.]7", "203.0.113.7", "VALID")]),
    ("(10.1.2.3)", [("IPV4", "10.1.2.3", "10.1.2.3", "VALID")]),
    ("v1.2.3.4 build", []),
    ("version 1.2.3.4", [("IPV4", "1.2.3.4", "1.2.3.4", "AMBIGUOUS")]),
    ("addr 2001:DB8:0:0::1 ok", [("IPV6", "2001:DB8:0:0::1", "2001:db8::1", "VALID")]),
    ("at 12:30:45 and 00:1a:2b:3c:4d:5e", []),
    ("std::vector<int>", []),
    ("go to hxxps://bad[.]example[.]com/x?y=1).", [("URL", "hxxps://bad[.]example[.]com/x?y=1",
                                                  "https://bad.example.com/x?y=1", "VALID")]),
    ("http://[2001:db8::2]:8443/p", [("URL", "http://[2001:db8::2]:8443/p", "http://[2001:db8::2]:8443/p", "VALID")]),
    ("url http://198.51.100.1/a,", [("URL", "http://198.51.100.1/a", "http://198.51.100.1/a", "VALID")]),
    ("Mail Bob.Smith@Example.COM now", [("EMAIL", "Bob.Smith@Example.COM", "Bob.Smith@example.com", "VALID")]),
    ("ops[at]relay[.]example[.]org", [("EMAIL", "ops[at]relay[.]example[.]org", "ops@relay.example.org", "VALID")]),
    ("Visit Example.COM.", [("DOMAIN", "Example.COM", "example.com", "VALID")]),
    ("bad[.]example[.]net", [("DOMAIN", "bad[.]example[.]net", "bad.example.net", "VALID")]),
    ("open invoice.zip", [("DOMAIN", "invoice.zip", "invoice.zip", "AMBIGUOUS")]),
    ("pkg com.example.mobile", [("DOMAIN", "com.example.mobile", "com.example.mobile", "AMBIGUOUS")]),
    ("run file.exe and os.path", []),
    ("münchen.de", [("DOMAIN", "münchen.de", "xn--mnchen-3ya.de", "VALID")]),
    ("md5 D41D8CD98F00B204E9800998ECF8427E", [("MD5", "D41D8CD98F00B204E9800998ECF8427E",
                                              "d41d8cd98f00b204e9800998ecf8427e", "VALID")]),
    ("sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709", [("SHA1", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                                                        "da39a3ee5e6b4b0d3255bfef95601890afd80709", "VALID")]),
    ("x" + "a1" * 32 + "y", []),
    ("CVE-2021-44228 and cve-2017-0199", [("CVE", "CVE-2021-44228", "CVE-2021-44228", "VALID"),
                                          ("CVE", "cve-2017-0199", "CVE-2017-0199", "VALID")]),
    ("CVE‑2020‑1472", [("CVE", "CVE‑2020‑1472", "CVE-2020-1472", "VALID")]),
    ("CVE-2019-1234567", [("CVE", "CVE-2019-1234567", "CVE-2019-1234567", "VALID")]),
    ("CWE-787 and CWE 79", [("CWE", "CWE-787", "CWE-787", "VALID"), ("CWE", "CWE 79", "CWE-79", "VALID")]),
]


@pytest.mark.parametrize("text,expected", ORACLE)
def test_oracle_table(text, expected):
    assert acc(text) == expected


@pytest.mark.parametrize("text,expected", [
    ("192.168.001.1", ("IPV4", "192.168.001.1", "IPV4_LEADING_ZERO_AMBIGUOUS")),
    ("10.0.0.256", ("IPV4", "10.0.0.256", "IPV4_OCTET_OUT_OF_RANGE")),
    ("CVE-1998-0001", ("CVE", "CVE-1998-0001", "CVE_YEAR_OUT_OF_RANGE")),
    ("CVE-2031-0001", ("CVE", "CVE-2031-0001", "CVE_YEAR_OUT_OF_RANGE")),
    ("CVE-2020-01234", ("CVE", "CVE-2020-01234", "CVE_SEQUENCE_LEADING_ZERO")),
    ("0" * 64, ("SHA256", "0" * 64, "DEGENERATE_HEX_STRING")),
    ("ab" * 25, ("HASH", "ab" * 25, "HEX_LENGTH_NOT_A_SUPPORTED_DIGEST")),
    ("http://exa mple", ("URL", "http://exa", "URL_HOST_EMPTY_OR_SINGLE_LABEL")),
    ("hxxp://bad.invalidtldzz/x", ("URL", "hxxp://bad.invalidtldzz/x", "URL_HOST_TLD_NOT_IN_PINNED_ICANN_LIST")),
])
def test_rejected_candidates_are_reported(text, expected):
    assert expected in rej(text)


def test_defang_surface_preserved_and_offsets_exact():
    t = "Callback hxxp://evil[.]example[.]com/p and 198.51.100[.]9 twice: 198.51.100[.]9"
    a, _ = extract_indicators(t)
    for i in a:
        assert t[i.start:i.end] == i.surface
    assert [i.defanged for i in a] == [True, True, True]
    assert a[1].start != a[2].start and a[1].normalized == a[2].normalized == "198.51.100.9"


def test_url_contains_domain_and_ip_only_once():
    a = acc("http://sub.example.com:8080/x and http://192.0.2.5/")
    assert [x[0] for x in a] == ["URL", "URL"]


def test_attack_ids_with_and_without_kb(synth_gazetteer):
    kb = synth_gazetteer.kb_index()
    a = acc("T1059.001, T1059, TA0002, T1193, T9999", attack_index=kb)
    assert a == [("ATTACK_TECHNIQUE", "T1059.001", "T1059.001", "VALID"), ("ATTACK_TECHNIQUE", "T1059", "T1059", "VALID"),
                 ("ATTACK_TACTIC", "TA0002", "TA0002", "VALID"), ("ATTACK_TECHNIQUE", "T1193", "T1193", "VALID"),
                 ("ATTACK_TECHNIQUE", "T9999", "T9999", "AMBIGUOUS")]
    a2, _ = extract_indicators("T1059", attack_index=None)
    assert a2[0].state == "AMBIGUOUS" and a2[0].reasons == ["KNOWLEDGE_BASE_UNAVAILABLE"]
    a3, _ = extract_indicators("T1193", attack_index=kb)
    assert a3[0].reasons == ["ATTACK_OBJECT_REVOKED"]


def test_cve_is_textual_reference_only():
    a, _ = extract_indicators("CVE-2024-3400")
    assert a[0].attributes["record_verification"] == "TEXTUAL_REFERENCE_ONLY"
    assert "cvss" not in str(a[0].__dict__).lower() and "severity" not in str(a[0].__dict__).lower()


def test_hash_role_not_integrity():
    a, _ = extract_indicators("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert a[0].attributes["role"] == "CTI_OBSERVABLE_NOT_INTEGRITY_PROOF"


def test_homoglyph_and_idna():
    s, n, r, _ = validate_domain("exаmple.com")  # Cyrillic a
    assert s == "AMBIGUOUS" and "MIXED_SCRIPT_LABEL_HOMOGLYPH_RISK" in r and n.startswith("xn--")
    assert validate_domain("-bad.com")[0] == "REJECTED"
    assert validate_domain("a" * 64 + ".com")[0] == "REJECTED"


def test_refang_variants():
    assert refang("hXXps[:]//a(.)b{.}c[dot]d") == "https://a.b.c.d"
    assert refang("x(at)y[.]z") == "x@y.z"


def test_no_network_during_extraction(no_network):
    extract_indicators("http://example.com 8.8.8.8 evil[.]example[.]org admin@example.net")


@settings(max_examples=300, deadline=None)
@given(st.integers(0, 2**32 - 1), st.sampled_from([".", "[.]", "(.)"]), st.sampled_from(["", " ", "(", "\n"]))
def test_property_ipv4_oracle(n, dot, pre):
    expected = str(ipaddress.IPv4Address(n))
    surface = dot.join(expected.split("."))
    text = f"{pre}{surface} end"
    a, _ = extract_indicators(text)
    ips = [i for i in a if i.type == "IPV4"]
    assert len(ips) == 1 and ips[0].normalized == expected and text[ips[0].start:ips[0].end] == surface


@settings(max_examples=200, deadline=None)
@given(st.integers(0, 2**128 - 1))
def test_property_ipv6_oracle(n):
    ip = ipaddress.IPv6Address(n)
    for form in (ip.exploded, ip.compressed):
        if form.count(":") < 2 or "." in form or form == "::":  # bare "::" excluded by design (B02-PD-08)
            continue
        a, _ = extract_indicators(f"host {form} ok")
        v6 = [i for i in a if i.type == "IPV6"]
        assert len(v6) == 1 and v6[0].normalized == ip.compressed


@settings(max_examples=200, deadline=None)
@given(st.sampled_from([32, 40, 64, 128]), st.binary(min_size=64, max_size=64))
def test_property_hash_length_classification(n, b):
    h = (b.hex() * 2)[:n]
    if len(set(h)) <= 2 or h.isdigit() or h.isalpha():
        return
    a, _ = extract_indicators(f"hash={h};")
    assert [(i.type, i.normalized) for i in a] == [({32: "MD5", 40: "SHA1", 64: "SHA256", 128: "SHA512"}[n], h)]


@settings(max_examples=150, deadline=None)
@given(st.text(max_size=400))
def test_property_spans_always_exact(text):
    a, r = extract_indicators(text)
    for i in a + r:
        assert text[i.start:i.end] == i.surface
    for x, y in zip(a, a[1:]):
        assert x.end <= y.start  # accepted candidates never overlap


def test_two_digit_leading_zero_octet_rejected():
    # added after mutation survivor M02
    assert ("IPV4", "10.01.2.3", "IPV4_LEADING_ZERO_AMBIGUOUS") in rej("10.01.2.3")
