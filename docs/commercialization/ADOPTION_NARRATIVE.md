# Adoption-potential narrative (supported claims only)

This narrative serves the official 30% "plan to adoption" criterion. Each sentence is backed by the [verified-claims register](VERIFIED_CLAIMS_REGISTER.json), the [E01 analysis](E01_MARKET_ANALYSIS.md) or the [E02 strategy](E02_COMMERCIALIZATION_STRATEGY.md). It contains no customer quotation, interview result, letter of intent, partnership or revenue, because none exists.

## The problem we target

Security teams regularly pass incident evidence to someone outside their organization: an MSSP to its client, a bank to its auditor, a responder to an investigator. Our market study documented how incumbent SIEM, forensic and evidence-management products export and audit evidence. It could not confirm, from public documentation, whether a recipient of the closest custody product's export can authenticate the origin and custody history independently of that platform; that question remains open, and we claim nothing about it. The adoption hypothesis is that recipients want to check a handoff themselves, and that producers would pay to make that easy. It is a hypothesis until discovery tests it.

## What makes adoption realistic

- **It fits next to existing tools.** VERITRACE consumes exports; it does not ask a SOC to replace its SIEM or forensic suite.
- **The recipient side is free and standalone.** The verifier runs on the recipient's machine, re-reads the Registry and the chain, and refuses to report anything it could not check (VC-L03).
- **It is honest about the infrastructure it depends on.** We measured the Compellio Registry independently and designed around the weaknesses we found (VC-G03, VC-G05). Buyers' security reviewers can read those findings.
- **The first step is small.** A 90-day, self-hosted, non-production pilot on synthetic or redacted data, estimated at about 15 person-days of our effort, with measures agreed before it starts.

## Who we will approach first

1. MSSPs and mature SOCs with recurring cross-organization handoffs (primary).
2. Regulated financial institutions in Kosovo — a concrete, countable starting frame of 10 banks and 12 insurers (Central Bank of Kosovo, 2026).
3. Independent auditors and forensic consultancies as recommenders of the free verifier.

Contacts will follow the existing discovery protocol, with consent, after separate authorization. None has been made.

## What we will measure

Verification time against the incumbent handoff; detection of seeded alterations, wrong versions and missing items; zero cross-tenant disclosures; the share of recipients who complete verification without our help; and analyst time to prepare a releasable package.

## What must be true before customer data

The genuine Registry workflow must be re-run on the integrated candidate; custody records must be signed with a managed key lifecycle; security hardening must be integrated; supported runtimes must replace laboratory exceptions; and an independent security test must pass (E02 §10).

## Economics in one paragraph

Our reproducible cost model estimates a pilot at about EUR 1,900 of engineering effort and an annual cost to serve of about EUR 2,300 per self-hosted customer. Covering a lean 2.5-person team would need roughly 8–14 paying organizations at hypothesis prices, which is more than the Kosovo regulated frame alone would plausibly yield. MSSPs, which bundle several client tenants, and early regional reach are therefore part of the plan. All of these figures are assumptions to be replaced by measured values.
