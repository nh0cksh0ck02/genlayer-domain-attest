"""Direct mode unit tests for DomainAttest Intelligent Contract."""

import json

from tests.direct.conftest import to_hex

GOOGLE_TXT = "v=spf1 include:_spf.example.org -all"
# Cloudflare DoH wraps TXT chunks in RFC 1035 double quotes (and may split segments)
CLOUDFLARE_TXT = '"v=spf1 include:_spf.example.org" " -all"'
WK_BODY = "Contact: https://hackerone.com/cloudflare\nPolicy: https://www.cloudflare.com/disclosure/\n"


def _mock_doh(
    vm,
    domain="cloudflare.com",
    g_status=200,
    g_dns_status=0,
    g_ad=True,
    g_txt=GOOGLE_TXT,
    c_status=200,
    c_dns_status=0,
    c_ad=True,
    c_txt=CLOUDFLARE_TXT,
    wk_status=200,
    wk_body=WK_BODY,
    wk_www_status=200,
    wk_www_body=WK_BODY,
):
    g_payload = {
        "Status": g_dns_status,
        "AD": g_ad,
        "Answer": [{"name": domain + ".", "type": 16, "data": g_txt}] if g_txt else [],
    }
    c_payload = {
        "Status": c_dns_status,
        "AD": c_ad,
        "Answer": [{"name": domain, "type": 16, "data": c_txt}] if c_txt else [],
    }
    vm.mock_web(
        rf".*dns\.google/resolve\?name={domain}&type=TXT.*",
        {"status": g_status, "body": json.dumps(g_payload)},
    )
    vm.mock_web(
        rf".*cloudflare-dns\.com/dns-query\?name={domain}&type=TXT.*",
        {"status": c_status, "body": json.dumps(c_payload)},
    )
    vm.mock_web(
        rf".*https://{domain}/\.well-known/security\.txt.*",
        {"status": wk_status, "body": wk_body},
    )
    vm.mock_web(
        rf".*https://www\.{domain}/\.well-known/security\.txt.*",
        {"status": wk_www_status, "body": wk_www_body},
    )


def test_register_policy_and_domain_validation(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/domain_attest.py")
    direct_vm.sender = direct_alice
    c.register_policy(
        "cf-sec",
        "CLOUDFLARE.COM.",
        "v=spf1",
        "/.well-known/security.txt",
        "hackerone.com/cloudflare",
        True,
        True,
    )
    p = c.get_policy("cf-sec")
    assert p["domain"] == "cloudflare.com"
    assert p["owner"] == to_hex(direct_alice)
    assert len(c.list_policies()) == 1

    for bad_domain in ("localhost", "127.0.0.1", "app.internal", "home.lan", "bad..com", "-x.com"):
        with direct_vm.expect_revert("[EXPECTED]"):
            c.register_policy("bad-" + str(len(bad_domain)), bad_domain, "v=spf1", "", "", False, False)

    with direct_vm.expect_revert("well_known_path"):
        c.register_policy("bad-wk", "example.org", "v=spf1", "/robots.txt", "abc", False, False)


def test_owner_only_controls(direct_vm, direct_deploy, direct_alice, direct_bob):
    c = direct_deploy("contracts/domain_attest.py")
    direct_vm.sender = direct_alice
    c.register_policy("p1", "example.org", "v=spf1", "", "", False, False)

    direct_vm.sender = direct_bob
    with direct_vm.expect_revert("Only policy owner"):
        c.set_policy_active("p1", False)
    with direct_vm.expect_revert("Only policy owner"):
        c.update_policy_markers("p1", "new-marker", "", "")

    direct_vm.sender = direct_alice
    c.update_policy_markers("p1", "genlayer-verify=", "/.well-known/security.txt", "sec")
    c.set_policy_active("p1", False)
    p = c.get_policy("p1")
    assert p["expected_txt_marker"] == "genlayer-verify="
    assert p["active"] is False


def test_verified_quorum_dnssec_unquotes_cloudflare_chunks(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/domain_attest.py")
    direct_vm.sender = direct_alice
    c.register_policy(
        "cf-sec",
        "cloudflare.com",
        "v=spf1 include:_spf.example.org -all",
        "/.well-known/security.txt",
        "hackerone.com/cloudflare",
        True,
        True,
    )
    _mock_doh(direct_vm)

    aid = c.verify_domain("cf-sec", "Cloudflare Root")
    att = c.get_attestation(aid)
    assert att["verdict"] == "VERIFIED_QUORUM_DNSSEC"
    assert att["trust_score"] == 100
    assert att["proof_mask"] == 15
    assert att["google_matched"] is True
    assert att["cloudflare_matched"] is True
    assert att["dnssec_both"] is True
    assert att["well_known_matched"] is True
    assert len(att["txt_proof_sha256"]) == 64


def test_well_known_single_hop_www_redirect(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/domain_attest.py")
    direct_vm.sender = direct_alice
    c.register_policy(
        "cf-redir",
        "cloudflare.com",
        "v=spf1",
        "/.well-known/security.txt",
        "hackerone.com/cloudflare",
        True,
        True,
    )
    _mock_doh(direct_vm, wk_status=301, wk_body="", wk_www_status=200, wk_www_body=WK_BODY)

    aid = c.verify_domain("cf-redir", "Redirect Test")
    att = c.get_attestation(aid)
    assert att["well_known_matched"] is True
    assert att["proof_mask"] == 15
    assert att["trust_score"] == 100


def test_verified_quorum_without_dnssec(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/domain_attest.py")
    direct_vm.sender = direct_alice
    c.register_policy("nodnssec", "cloudflare.com", "v=spf1", "", "", False, False)
    _mock_doh(direct_vm, g_ad=False, c_ad=False)

    aid = c.verify_domain("nodnssec", "Unsigned Zone")
    att = c.get_attestation(aid)
    assert att["verdict"] == "VERIFIED_QUORUM"
    assert att["trust_score"] == 85
    assert att["proof_mask"] == 3


def test_dnssec_required_failure(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/domain_attest.py")
    direct_vm.sender = direct_alice
    c.register_policy("strict-dnssec", "cloudflare.com", "v=spf1", "", "", True, False)
    _mock_doh(direct_vm, g_ad=True, c_ad=False)

    aid = c.verify_domain("strict-dnssec", "Partial DNSSEC")
    att = c.get_attestation(aid)
    assert att["verdict"] == "DNSSEC_REQUIRED"
    assert att["trust_score"] == 40
    assert att["dnssec_both"] is False


def test_well_known_missing(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/domain_attest.py")
    direct_vm.sender = direct_alice
    c.register_policy(
        "wk-req",
        "cloudflare.com",
        "v=spf1",
        "/.well-known/security.txt",
        "missing-marker",
        True,
        True,
    )
    _mock_doh(direct_vm)

    aid = c.verify_domain("wk-req", "Missing Well Known")
    att = c.get_attestation(aid)
    assert att["verdict"] == "WELL_KNOWN_MISSING"
    assert att["trust_score"] == 60
    assert att["proof_mask"] == 7


def test_resolver_divergence_detection(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/domain_attest.py")
    direct_vm.sender = direct_alice
    c.register_policy("div", "cloudflare.com", "v=spf1", "", "", False, False)
    _mock_doh(direct_vm, g_txt=GOOGLE_TXT, c_txt='"unrelated=1"')

    aid = c.verify_domain("div", "Split Horizon")
    att = c.get_attestation(aid)
    assert att["verdict"] == "RESOLVER_DIVERGENCE"
    assert att["trust_score"] == 20
    assert att["proof_mask"] == 5  # bit 1 (Google TXT match) + bit 4 (both resolvers AD=true)


def test_unverified_when_no_resolver_matches(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/domain_attest.py")
    direct_vm.sender = direct_alice
    c.register_policy("none", "cloudflare.com", "genlayer-proof=missing", "", "", False, False)
    _mock_doh(direct_vm, g_ad=False, c_ad=False)

    aid = c.verify_domain("none", "Unverified")
    att = c.get_attestation(aid)
    assert att["verdict"] == "UNVERIFIED"
    assert att["trust_score"] == 0
    assert att["proof_mask"] == 0


def test_both_resolvers_503_raises_transient(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/domain_attest.py")
    direct_vm.sender = direct_alice
    c.register_policy("down", "cloudflare.com", "v=spf1", "", "", False, False)
    _mock_doh(direct_vm, g_status=503, c_status=502)

    with direct_vm.expect_revert("[TRANSIENT]"):
        c.verify_domain("down", "Outage")


def test_challenge_attestation_revocation_and_upheld(
    direct_vm, direct_deploy, direct_alice, direct_bob, direct_charlie
):
    c = direct_deploy("contracts/domain_attest.py")
    direct_vm.sender = direct_alice
    c.register_policy(
        "cf-live",
        "cloudflare.com",
        "v=spf1",
        "/.well-known/security.txt",
        "hackerone.com/cloudflare",
        True,
        True,
    )
    _mock_doh(direct_vm)

    direct_vm.sender = direct_bob
    aid1 = c.verify_domain("cf-live", "First Proof")

    direct_vm.sender = direct_charlie
    assert c.challenge_attestation(aid1, "Check record still intact.") == "UPHELD"
    assert c.get_challenger_points(to_hex(direct_charlie)) == 0
    with direct_vm.expect_revert("already resolved"):
        c.challenge_attestation(aid1, "Double challenge")

    direct_vm.sender = direct_bob
    aid2 = c.verify_domain("cf-live", "Second Proof")
    direct_vm.clear_mocks()
    _mock_doh(direct_vm, g_txt="revoked=true", c_txt='"revoked=true"')

    direct_vm.sender = direct_charlie
    assert c.challenge_attestation(aid2, "TXT marker was removed.") == "REVOKED"
    att2 = c.get_attestation(aid2)
    assert att2["verdict"] == "UNVERIFIED"
    assert att2["trust_score"] == 0
    assert c.get_challenger_points(to_hex(direct_charlie)) == 10
    assert c.get_summary_stats()["total_revocations"] == 1
