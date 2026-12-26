# DomainAttest — Zero-LLM Multi-Resolver DoH Domain Attestation

A standalone GenLayer Intelligent Contract that verifies domain ownership and security attestations with **zero LLM dependencies**, using dual independent DNS-over-HTTPS (DoH) resolvers, RFC 1035 TXT normalization, DNSSEC `AD` validation, and single-hop `/.well-known/*` HTTPS checks.

- **GenLayer Studio Contract:** `0x73682ce60a382FB044B552b54B65D41943292fF9`
- **Studio Explorer:** https://explorer-studio.genlayer.com/address/0x73682ce60a382FB044B552b54B65D41943292fF9
- **Network:** GenLayer Studionet (`https://studio.genlayer.com/api`)

## Architecture & Consensus Design

`contracts/domain_attest.py` achieves high-assurance domain attestation purely through deterministic cross-resolver consensus (`gl.eq_principle.strict_eq`):

1. **Dual Independent DoH Quorum:** Queries both:
   - Google Public DNS (`https://dns.google/resolve?name={domain}&type=TXT`)
   - Cloudflare DNS (`https://cloudflare-dns.com/dns-query?name={domain}&type=TXT`, `Accept: application/dns-json`)
2. **RFC 1035 TXT Unquoting & Normalization:** Rejoins split quoted TXT character-strings returned by Cloudflare DoH so both resolvers produce identical canonical TXT records, hashed deterministically into `txt_proof_sha256`.
3. **DNSSEC Validation (`AD` Flag):** Checks the Authentic Data (`AD`) bit from both resolvers independently (`dnssec_both`).
4. **HTTPS `/.well-known/*` Check:** Verifies an optional marker under `/.well-known/*` with a bounded single-hop `www.` fallback on HTTP `301`/`302`/`307`/`308`.
5. **Deterministic Bitmask & Trust Scoring:**
   - `proof_mask` (`0..15`):
     - bit `1` — Google DoH TXT match
     - bit `2` — Cloudflare DoH TXT match
     - bit `4` — DNSSEC `AD=true` on both resolvers
     - bit `8` — `/.well-known/*` marker match
   - Verdicts & `trust_score`:
     - `VERIFIED_QUORUM_DNSSEC` (`100`) — dual match + DNSSEC `AD` (and `/.well-known/*` if required)
     - `VERIFIED_QUORUM` (`85`) — dual match without DNSSEC (when `require_dnssec=false`)
     - `WELL_KNOWN_MISSING` (`60`) — dual TXT match, required `/.well-known/*` marker missing
     - `DNSSEC_REQUIRED` (`40`) — dual TXT match, required DNSSEC `AD` missing
     - `RESOLVER_DIVERGENCE` (`20`) — split-horizon / single-resolver mismatch
     - `UNVERIFIED` (`0`) — neither resolver matched
6. **Permissionless Revocation Challenge (`challenge_attestation`):** Anyone can challenge an `ACTIVE` attestation to trigger live re-verification; if the domain no longer satisfies quorum, the attestation is marked `REVOKED` and the challenger earns points.

## Contract Methods (`11` total: `6` view, `5` write)

| Type | Method | Description |
|------|--------|-------------|
| write | `register_policy` | Register a domain verification policy (`domain`, `expected_txt_marker`, optional `well_known_path`/`well_known_marker`, `require_dnssec`, `require_well_known`). |
| write | `set_policy_active` | Owner-only toggle to pause or resume a policy. |
| write | `update_policy_markers` | Owner-only update of TXT / `/.well-known/*` markers. |
| write | `verify_domain` | Run dual DoH + DNSSEC + `/.well-known/*` quorum verification and mint an attestation record. |
| write | `challenge_attestation` | Permissionless live re-check; revokes stale attestations and rewards valid challengers. |
| view | `get_policy`, `list_policies` | Retrieve domain policy definitions. |
| view | `get_attestation`, `list_attestations` | Retrieve attestation verdicts, `proof_mask`, `trust_score`, and `txt_proof_sha256`. |
| view | `get_challenger_points` | Read challenger reward score for an address. |
| view | `get_summary_stats` | Global counters (`total_policies`, `active_policies`, `total_attestations`, `total_revocations`). |

## Live Studionet Deployment Evidence

Deployed from `0xf86368EE5C46bbad16aB8371528292f5982e65aA` (full JSON in [`deployment.json`](./deployment.json)):

| Action | Finalized Transaction Hash | Result |
|--------|----------------------------|--------|
| Deploy `DomainAttest` | `0x46242af8ca0cb611d97f1ce50c5573235c1b75a1dc73ffdb5849b713873d41fa` | `SUCCESS` (`status=7`, `result=1`) |
| `register_policy("cf-dnssec", "cloudflare.com", ...)` | `0x99fcc7b84cdf366b18eb2dad442f9c6458ea1d8e911ca7e4d29fc12d37cd62be` | `SUCCESS` (`require_dnssec=true`, `/.well-known/security.txt`) |
| `verify_domain("cf-dnssec", "Cloudflare Root")` | `0xf300f22f144f58d3951173ae217e9f6ed424db1206cfef90b0220803c93670bc` | `VERIFIED_QUORUM_DNSSEC`, `trust_score=100`, `proof_mask=15`, `txt_proof_sha256=efbe6abe343ea794...` |

## Verification & Local Development

```bash
pip install -r requirements.txt

# Static lint & contract validation
genvm-lint check contracts/domain_attest.py

# Direct mode unit tests (11/11 passing)
python -m pytest tests/direct/ -v
```

## License

MIT
