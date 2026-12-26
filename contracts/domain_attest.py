# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
"""
DomainAttest — Multi-Resolver DNSSEC DoH & .well-known Domain Identity Proof on GenLayer.

Purely deterministic cross-channel web consensus (zero LLM dependency):
1. Independently queries two separate DNS-over-HTTPS resolvers (Google DoH and
   Cloudflare DoH) for TXT records, normalizes RFC 1035 quoted string chunks,
   checks DNSSEC Authentic Data (`AD`) flags across both resolvers, and hashes
   the canonical matched TXT evidence via SHA-256.
2. Optionally verifies an HTTPS `/.well-known/*` marker with single-hop `www.`
   redirect handling on HTTP 301/302/307/308.
3. Computes an exact bitmask (`proof_mask`), integer `trust_score` (0..100),
   and verdict (`VERIFIED_QUORUM_DNSSEC`, `VERIFIED_QUORUM`, `WELL_KNOWN_MISSING`,
   `RESOLVER_DIVERGENCE`, `DNSSEC_REQUIRED`, `UNVERIFIED`), enforced via strict
   independent validator re-execution and permissionless challenge revocation.
"""

from dataclasses import dataclass
import hashlib
import json
from genlayer import *

ERROR_EXPECTED = "[EXPECTED]"
ERROR_EXTERNAL = "[EXTERNAL]"
ERROR_TRANSIENT = "[TRANSIENT]"

VERIFIED_VERDICTS = ("VERIFIED_QUORUM_DNSSEC", "VERIFIED_QUORUM")


@allow_storage
@dataclass
class AttestPolicy:
    policy_id: str
    domain: str
    expected_txt_marker: str
    well_known_path: str
    well_known_marker: str
    require_dnssec: bool
    require_well_known: bool
    active: bool
    owner: str


@allow_storage
@dataclass
class DomainAttestation:
    attestation_id: str
    policy_id: str
    domain: str
    subject_label: str
    verdict: str
    trust_score: u256
    proof_mask: u256
    google_matched: bool
    cloudflare_matched: bool
    dnssec_both: bool
    well_known_matched: bool
    txt_proof_sha256: str
    status: str
    challenge_reason: str
    submitter: str
    challenger: str


def _validate_nonempty(value: str, label: str, max_len: int) -> str:
    cleaned = value.strip()
    if len(cleaned) == 0 or len(cleaned) > max_len:
        raise gl.vm.UserError(
            f"{ERROR_EXPECTED} Invalid {label}: length must be 1..{max_len}"
        )
    return cleaned


def _validate_id(value: str, label: str) -> str:
    cleaned = _validate_nonempty(value, label, 64)
    for ch in cleaned:
        if ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_":
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} Invalid {label}: allowed characters are A-Z, a-z, 0-9, '-', '_'"
            )
    return cleaned


def _normalize_domain(domain: str) -> str:
    cleaned = domain.strip().lower()
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]
    if len(cleaned) < 4 or len(cleaned) > 253 or "." not in cleaned:
        raise gl.vm.UserError(
            f"{ERROR_EXPECTED} Invalid domain: must be a valid public hostname"
        )
    if ".." in cleaned:
        raise gl.vm.UserError(f"{ERROR_EXPECTED} Invalid domain: empty label")
    for ch in cleaned:
        if ch not in "abcdefghijklmnopqrstuvwxyz0123456789.-":
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} Invalid domain character: {ch}"
            )
    if (
        cleaned == "localhost"
        or cleaned.endswith(".local")
        or cleaned.endswith(".internal")
        or cleaned.endswith(".lan")
        or cleaned.endswith(".localhost")
    ):
        raise gl.vm.UserError(
            f"{ERROR_EXPECTED} Private or local domains are forbidden"
        )
    labels = cleaned.split(".")
    if all(lbl.isdigit() for lbl in labels):
        raise gl.vm.UserError(f"{ERROR_EXPECTED} Raw IP literals are forbidden")
    for lbl in labels:
        if len(lbl) == 0 or len(lbl) > 63:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Invalid DNS label length")
        if lbl.startswith("-") or lbl.endswith("-"):
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} DNS label cannot start or end with '-'"
            )
    return cleaned


def _validate_well_known_path(path: str) -> str:
    cleaned = path.strip()
    if cleaned == "":
        return ""
    if len(cleaned) > 160 or not cleaned.startswith("/.well-known/"):
        raise gl.vm.UserError(
            f"{ERROR_EXPECTED} well_known_path must be empty or start with '/.well-known/'"
        )
    if ".." in cleaned or " " in cleaned or "\n" in cleaned or "\r" in cleaned:
        raise gl.vm.UserError(f"{ERROR_EXPECTED} Invalid well_known_path")
    return cleaned


def _unquote_txt(raw: str) -> str:
    """Normalize RFC 1035 TXT strings (handles quoted & concatenated chunks)."""
    text = raw.strip()
    if not text.startswith('"'):
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    in_quotes = False
    while i < n:
        ch = text[i]
        if ch == "\\" and in_quotes and i + 1 < n:
            out.append(text[i + 1])
            i += 2
            continue
        if ch == '"':
            in_quotes = not in_quotes
            i += 1
            continue
        if in_quotes:
            out.append(ch)
        i += 1
    return "".join(out)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_doh_txt(body_text: str) -> dict:
    try:
        payload = json.loads(body_text)
    except Exception:
        raise gl.vm.UserError(f"{ERROR_TRANSIENT} Resolver returned non-JSON payload")
    if not isinstance(payload, dict):
        raise gl.vm.UserError(f"{ERROR_TRANSIENT} Resolver JSON must be an object")
    dns_status = int(payload.get("Status", -1))
    ad_flag = bool(payload.get("AD", False))
    records: list[str] = []
    answers = payload.get("Answer", [])
    if isinstance(answers, list):
        for ans in answers:
            if isinstance(ans, dict) and int(ans.get("type", 0)) == 16:
                raw_data = str(ans.get("data", ""))
                norm = _unquote_txt(raw_data)
                if len(norm) > 0:
                    records.append(norm)
    return {"dns_status": dns_status, "ad": ad_flag, "records": records}


def _handle_leader_error(leaders_res: gl.vm.Result, leader_fn) -> bool:
    leader_msg = leaders_res.message if hasattr(leaders_res, "message") else ""
    try:
        leader_fn()
        return False
    except gl.vm.UserError as e:
        validator_msg = e.message if hasattr(e, "message") else str(e)
        if validator_msg.startswith(ERROR_EXPECTED) or validator_msg.startswith(
            ERROR_EXTERNAL
        ):
            return validator_msg == leader_msg
        if validator_msg.startswith(ERROR_TRANSIENT) and leader_msg.startswith(
            ERROR_TRANSIENT
        ):
            return True
        return False
    except Exception:
        return False


def _run_domain_verification(
    domain: str,
    expected_txt_marker: str,
    well_known_path: str,
    well_known_marker: str,
    require_dnssec: bool,
    require_well_known: bool,
) -> dict:
    google_url = f"https://dns.google/resolve?name={domain}&type=TXT"
    cf_url = f"https://cloudflare-dns.com/dns-query?name={domain}&type=TXT"

    def leader_fn() -> dict:
        google_ok = False
        cf_ok = False
        google_data = {"dns_status": -1, "ad": False, "records": []}
        cf_data = {"dns_status": -1, "ad": False, "records": []}

        g_res = gl.nondet.web.get(google_url)
        g_code = int(g_res.status)
        if g_code >= 200 and g_code < 300:
            google_data = _parse_doh_txt(g_res.body.decode("utf-8", errors="replace"))
            google_ok = True
        elif g_code >= 400 and g_code < 500:
            raise gl.vm.UserError(
                f"{ERROR_EXTERNAL} Google DoH returned HTTP {g_code}"
            )

        c_res = gl.nondet.web.get(
            cf_url, headers={"Accept": "application/dns-json"}
        )
        c_code = int(c_res.status)
        if c_code >= 200 and c_code < 300:
            cf_data = _parse_doh_txt(c_res.body.decode("utf-8", errors="replace"))
            cf_ok = True
        elif c_code >= 400 and c_code < 500:
            raise gl.vm.UserError(
                f"{ERROR_EXTERNAL} Cloudflare DoH returned HTTP {c_code}"
            )

        if not google_ok and not cf_ok:
            raise gl.vm.UserError(
                f"{ERROR_TRANSIENT} Both DoH resolvers unavailable (g={g_code}, cf={c_code})"
            )

        g_matches = sorted(
            list(
                set(
                    r
                    for r in google_data["records"]
                    if expected_txt_marker in r
                )
            )
        ) if google_ok and google_data["dns_status"] == 0 else []
        c_matches = sorted(
            list(
                set(
                    r
                    for r in cf_data["records"]
                    if expected_txt_marker in r
                )
            )
        ) if cf_ok and cf_data["dns_status"] == 0 else []

        google_matched = len(g_matches) > 0
        cloudflare_matched = len(c_matches) > 0
        dnssec_both = bool(
            google_ok and cf_ok and google_data["ad"] and cf_data["ad"]
        )

        # Canonical proof digest over sorted unique matched TXT records
        if google_matched and cloudflare_matched:
            shared = sorted(list(set(g_matches).intersection(set(c_matches))))
            proof_list = shared if len(shared) > 0 else sorted(list(set(g_matches + c_matches)))
        else:
            proof_list = sorted(list(set(g_matches + c_matches)))
        txt_proof_sha256 = _sha256_hex("\n".join(proof_list))

        well_known_matched = False
        if well_known_path != "":
            wk_url = f"https://{domain}{well_known_path}"
            wk_res = gl.nondet.web.get(wk_url)
            wk_code = int(wk_res.status)
            if wk_code in (301, 302, 307, 308) and not domain.startswith("www."):
                wk_res = gl.nondet.web.get(f"https://www.{domain}{well_known_path}")
                wk_code = int(wk_res.status)
            if wk_code >= 200 and wk_code < 300:
                wk_body = wk_res.body.decode("utf-8", errors="replace")
                well_known_matched = well_known_marker in wk_body

        proof_mask = (
            (1 if google_matched else 0)
            + (2 if cloudflare_matched else 0)
            + (4 if dnssec_both else 0)
            + (8 if well_known_matched else 0)
        )

        if google_matched and cloudflare_matched:
            if require_dnssec and not dnssec_both:
                verdict = "DNSSEC_REQUIRED"
                trust_score = 40
            elif require_well_known and not well_known_matched:
                verdict = "WELL_KNOWN_MISSING"
                trust_score = 60
            elif dnssec_both:
                verdict = "VERIFIED_QUORUM_DNSSEC"
                trust_score = 100
            else:
                verdict = "VERIFIED_QUORUM"
                trust_score = 85
        elif google_matched != cloudflare_matched:
            verdict = "RESOLVER_DIVERGENCE"
            trust_score = 20
        else:
            verdict = "UNVERIFIED"
            trust_score = 0

        return {
            "verdict": verdict,
            "trust_score": trust_score,
            "proof_mask": proof_mask,
            "google_matched": google_matched,
            "cloudflare_matched": cloudflare_matched,
            "dnssec_both": dnssec_both,
            "well_known_matched": well_known_matched,
            "txt_proof_sha256": txt_proof_sha256,
        }

    def validator_fn(leaders_res: gl.vm.Result) -> bool:
        if not isinstance(leaders_res, gl.vm.Return):
            return _handle_leader_error(leaders_res, leader_fn)
        ld = leaders_res.calldata
        if not isinstance(ld, dict):
            return False
        val = leader_fn()
        return (
            str(ld.get("verdict", "")) == str(val.get("verdict", ""))
            and int(ld.get("proof_mask", -1)) == int(val.get("proof_mask", -1))
            and int(ld.get("trust_score", -1)) == int(val.get("trust_score", -1))
            and str(ld.get("txt_proof_sha256", "")) == str(val.get("txt_proof_sha256", ""))
        )

    return gl.vm.run_nondet_unsafe(leader_fn, validator_fn)


class DomainAttest(gl.Contract):
    policies: TreeMap[str, AttestPolicy]
    attestations: TreeMap[str, DomainAttestation]
    policy_ids: DynArray[str]
    attestation_ids: DynArray[str]
    challenger_points: TreeMap[str, u256]
    total_attestations: u256
    total_revocations: u256

    def __init__(self):
        self.total_attestations = u256(0)
        self.total_revocations = u256(0)

    def _policy_to_dict(self, p: AttestPolicy) -> dict:
        return {
            "policy_id": p.policy_id,
            "domain": p.domain,
            "expected_txt_marker": p.expected_txt_marker,
            "well_known_path": p.well_known_path,
            "well_known_marker": p.well_known_marker,
            "require_dnssec": bool(p.require_dnssec),
            "require_well_known": bool(p.require_well_known),
            "active": bool(p.active),
            "owner": p.owner,
        }

    def _att_to_dict(self, a: DomainAttestation) -> dict:
        return {
            "attestation_id": a.attestation_id,
            "policy_id": a.policy_id,
            "domain": a.domain,
            "subject_label": a.subject_label,
            "verdict": a.verdict,
            "trust_score": int(a.trust_score),
            "proof_mask": int(a.proof_mask),
            "google_matched": bool(a.google_matched),
            "cloudflare_matched": bool(a.cloudflare_matched),
            "dnssec_both": bool(a.dnssec_both),
            "well_known_matched": bool(a.well_known_matched),
            "txt_proof_sha256": a.txt_proof_sha256,
            "status": a.status,
            "challenge_reason": a.challenge_reason,
            "submitter": a.submitter,
            "challenger": a.challenger,
        }

    def _require_owner(self, p: AttestPolicy) -> None:
        caller = gl.message.sender_address.as_hex
        if caller.lower() != p.owner.lower():
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} Only policy owner may perform this action"
            )

    @gl.public.write
    def register_policy(
        self,
        policy_id: str,
        domain: str,
        expected_txt_marker: str,
        well_known_path: str,
        well_known_marker: str,
        require_dnssec: bool,
        require_well_known: bool,
    ) -> None:
        pid = _validate_id(policy_id, "policy_id")
        if pid in self.policies:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Policy already exists: {pid}")
        norm_domain = _normalize_domain(domain)
        txt_marker = _validate_nonempty(expected_txt_marker, "expected_txt_marker", 200)
        wk_path = _validate_well_known_path(well_known_path)
        wk_marker = well_known_marker.strip()
        if wk_path != "" and len(wk_marker) == 0:
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} well_known_marker required when well_known_path is set"
            )
        if require_well_known and wk_path == "":
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} well_known_path required when require_well_known is true"
            )
        if len(wk_marker) > 200:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} well_known_marker too long")

        owner = gl.message.sender_address.as_hex
        self.policies[pid] = AttestPolicy(
            policy_id=pid,
            domain=norm_domain,
            expected_txt_marker=txt_marker,
            well_known_path=wk_path,
            well_known_marker=wk_marker,
            require_dnssec=bool(require_dnssec),
            require_well_known=bool(require_well_known),
            active=True,
            owner=owner,
        )
        self.policy_ids.append(pid)

    @gl.public.write
    def set_policy_active(self, policy_id: str, active: bool) -> None:
        pid = _validate_id(policy_id, "policy_id")
        if pid not in self.policies:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown policy: {pid}")
        p = self.policies[pid]
        self._require_owner(p)
        p.active = bool(active)
        self.policies[pid] = p

    @gl.public.write
    def update_policy_markers(
        self,
        policy_id: str,
        new_txt_marker: str,
        new_well_known_path: str,
        new_well_known_marker: str,
    ) -> None:
        pid = _validate_id(policy_id, "policy_id")
        if pid not in self.policies:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown policy: {pid}")
        p = self.policies[pid]
        self._require_owner(p)
        txt_marker = _validate_nonempty(new_txt_marker, "new_txt_marker", 200)
        wk_path = _validate_well_known_path(new_well_known_path)
        wk_marker = new_well_known_marker.strip()
        if p.require_well_known and (wk_path == "" or len(wk_marker) == 0):
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} Policy requires well-known path and marker"
            )
        p.expected_txt_marker = txt_marker
        p.well_known_path = wk_path
        p.well_known_marker = wk_marker
        self.policies[pid] = p

    @gl.public.write
    def verify_domain(self, policy_id: str, subject_label: str) -> str:
        pid = _validate_id(policy_id, "policy_id")
        if pid not in self.policies:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown policy: {pid}")
        p = self.policies[pid]
        if not p.active:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Policy is inactive: {pid}")
        label = _validate_nonempty(subject_label, "subject_label", 120)

        # Copy storage fields to local primitives before nondet execution
        domain = str(p.domain)
        txt_marker = str(p.expected_txt_marker)
        wk_path = str(p.well_known_path)
        wk_marker = str(p.well_known_marker)
        req_dnssec = bool(p.require_dnssec)
        req_wk = bool(p.require_well_known)
        submitter = gl.message.sender_address.as_hex

        res = _run_domain_verification(
            domain, txt_marker, wk_path, wk_marker, req_dnssec, req_wk
        )

        next_num = int(self.total_attestations) + 1
        att_id = f"{pid}:{next_num}"
        self.total_attestations = u256(next_num)
        self.attestations[att_id] = DomainAttestation(
            attestation_id=att_id,
            policy_id=pid,
            domain=domain,
            subject_label=label,
            verdict=str(res["verdict"]),
            trust_score=u256(int(res["trust_score"])),
            proof_mask=u256(int(res["proof_mask"])),
            google_matched=bool(res["google_matched"]),
            cloudflare_matched=bool(res["cloudflare_matched"]),
            dnssec_both=bool(res["dnssec_both"]),
            well_known_matched=bool(res["well_known_matched"]),
            txt_proof_sha256=str(res["txt_proof_sha256"]),
            status="ACTIVE",
            challenge_reason="",
            submitter=submitter,
            challenger="",
        )
        self.attestation_ids.append(att_id)
        return att_id

    @gl.public.write
    def challenge_attestation(self, attestation_id: str, reason: str) -> str:
        aid = _validate_nonempty(attestation_id, "attestation_id", 100)
        if aid not in self.attestations:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown attestation: {aid}")
        att = self.attestations[aid]
        if att.status != "ACTIVE":
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} Attestation is already resolved: {att.status}"
            )
        if att.policy_id not in self.policies:
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} Policy missing for attestation: {att.policy_id}"
            )
        why = _validate_nonempty(reason, "reason", 300)
        p = self.policies[att.policy_id]

        domain = str(p.domain)
        txt_marker = str(p.expected_txt_marker)
        wk_path = str(p.well_known_path)
        wk_marker = str(p.well_known_marker)
        req_dnssec = bool(p.require_dnssec)
        req_wk = bool(p.require_well_known)
        prev_verdict = str(att.verdict)
        prev_score = int(att.trust_score)
        challenger = gl.message.sender_address.as_hex

        res = _run_domain_verification(
            domain, txt_marker, wk_path, wk_marker, req_dnssec, req_wk
        )

        new_verdict = str(res["verdict"])
        new_score = int(res["trust_score"])
        att.challenge_reason = why
        att.challenger = challenger

        degraded = (
            (prev_verdict in VERIFIED_VERDICTS and new_verdict not in VERIFIED_VERDICTS)
            or new_score < prev_score
        )
        if degraded:
            att.verdict = new_verdict
            att.trust_score = u256(new_score)
            att.proof_mask = u256(int(res["proof_mask"]))
            att.google_matched = bool(res["google_matched"])
            att.cloudflare_matched = bool(res["cloudflare_matched"])
            att.dnssec_both = bool(res["dnssec_both"])
            att.well_known_matched = bool(res["well_known_matched"])
            att.txt_proof_sha256 = str(res["txt_proof_sha256"])
            att.status = "REVOKED"
            self.total_revocations = u256(int(self.total_revocations) + 1)
            prev_pts = (
                int(self.challenger_points[challenger])
                if challenger in self.challenger_points
                else 0
            )
            self.challenger_points[challenger] = u256(prev_pts + 10)
        else:
            att.status = "UPHELD"

        self.attestations[aid] = att
        return att.status

    @gl.public.view
    def get_policy(self, policy_id: str) -> dict:
        pid = policy_id.strip()
        if pid not in self.policies:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown policy: {pid}")
        return self._policy_to_dict(self.policies[pid])

    @gl.public.view
    def list_policies(self) -> list[dict]:
        out: list[dict] = []
        for pid in self.policy_ids:
            if pid in self.policies:
                out.append(self._policy_to_dict(self.policies[pid]))
        return out

    @gl.public.view
    def get_attestation(self, attestation_id: str) -> dict:
        aid = attestation_id.strip()
        if aid not in self.attestations:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown attestation: {aid}")
        return self._att_to_dict(self.attestations[aid])

    @gl.public.view
    def list_attestations(self) -> list[dict]:
        out: list[dict] = []
        for aid in self.attestation_ids:
            if aid in self.attestations:
                out.append(self._att_to_dict(self.attestations[aid]))
        return out

    @gl.public.view
    def get_challenger_points(self, account: str) -> int:
        addr = account.strip()
        if addr in self.challenger_points:
            return int(self.challenger_points[addr])
        return 0

    @gl.public.view
    def get_summary_stats(self) -> dict:
        active_policies = 0
        for pid in self.policy_ids:
            if pid in self.policies and self.policies[pid].active:
                active_policies += 1
        return {
            "total_policies": len(self.policy_ids),
            "active_policies": active_policies,
            "total_attestations": int(self.total_attestations),
            "total_revocations": int(self.total_revocations),
        }
