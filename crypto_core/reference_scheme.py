from __future__ import annotations
import random
from typing import Iterable, List, Tuple
from .parameters import DEFAULT_PARAMS, LatticeParams
from .hash_utils import (
    digest_matrix,
    hash_identity,
    hash_message_challenge,
    hash_time_identity,
)
from .kunodes import RevocationTree
from .matrix_ops import (
    mat_vec_mul,
    max_abs_centered,
    vec_add,
    vec_scalar_mul,
    vec_sub,
    vec_sum,
)
from .samplers import DiscreteGaussianSampler, rejection_accepts
from .types import (
    AggregateSignature,
    IdentitySecretKey,
    KeyUpdate,
    MasterPublicKey,
    MasterSecretKey,
    PublicParams,
    Signature,
    SigningKey,
)


class PaperReferenceCryptoCore:
    """Sprint-2 paper-faithful crypto reference.

    It implements the exact algorithm flow and algebraic verification equations
    from the paper:
        Setup -> KeyExt -> KeyUpdate -> GenSignKey -> Sign -> Verify -> AggSign -> AggVerify

    Important boundary:
        This is a mathematical/reference implementation. TrapGen/SamplePre are
        represented by programmable preimage generation so we can validate the
        equations and services. A production security implementation must replace
        this with a reviewed lattice trapdoor implementation or a standardized
        PQ signature baseline for deployment comparisons.
    """

    def __init__(self, params: LatticeParams = DEFAULT_PARAMS, seed: int = 2026):
        self.params = params
        self.seed = seed
        self.rng = random.Random(seed)
        self.pp, self.mpk, self.msk = self.setup()
        self.A_digest = digest_matrix(self.mpk.A)
        self.sign_rng = random.Random(seed + 1009)
        self.gaussian = DiscreteGaussianSampler(params.gaussian_sigma, seed=seed + 17)

    def setup(self) -> Tuple[PublicParams, MasterPublicKey, MasterSecretKey]:
        p = self.params
        # A is statistically uniform in Z_q^(n x m) in the paper's setup.
        A = [[self.rng.randrange(0, p.q) for _ in range(p.m)] for _ in range(p.n)]
        pp = PublicParams(n=p.n, m=p.m, q=p.q, c_mod=p.challenge_mod)
        # In the real scheme msk would be the trapdoor basis T_A.
        msk = MasterSecretKey(seed=f"reference-trapdoor-oracle-seed:{self.seed}")
        return pp, MasterPublicKey(A=A), msk

    def key_ext(self, identity: str) -> IdentitySecretKey:
        """Reference KeyExt(id): generate e_id with public image u_id = A e_id."""
        p = self.params
        e_id = hash_identity(identity, self.A_digest, p.m, p.small_bound)
        u_id = mat_vec_mul(self.mpk.A, e_id, p.q)
        return IdentitySecretKey(identity=identity, e_id=e_id, u_id=u_id)

    def key_update(self, identities: Iterable[str], revoked: Iterable[str], epoch: int) -> KeyUpdate:
        """Reference KeyUpdate for all non-revoked identities.

        Also stores KUNode metadata for Sprint-2 validation. The active update
        vectors remain per-identity because the paper's signer ultimately needs
        the time/update preimage component e_{id,T}.
        """
        p = self.params
        identities = sorted(set(identities))
        revoked_set = set(revoked)
        active_updates = {}
        public_u_t = {}
        for identity in identities:
            if identity in revoked_set:
                continue
            e_t = hash_time_identity(identity, epoch, self.A_digest, p.m, p.small_bound)
            u_t = mat_vec_mul(self.mpk.A, e_t, p.q)
            active_updates[identity] = e_t
            public_u_t[identity] = u_t
        ku = KeyUpdate(epoch=epoch, active_updates=active_updates, public_u_t=public_u_t, revoked=sorted(revoked_set))
        # Attach metadata without changing the dataclass API used by Sprint-1 services.
        if identities:
            tree = RevocationTree(identities)
            ku.ku_nodes = tree.ku_nodes(revoked_set)  # type: ignore[attr-defined]
            ku.ku_covered = {identity: tree.is_covered(identity, ku.ku_nodes) for identity in identities}  # type: ignore[attr-defined]
        return ku

    def gen_sign_key(self, sk: IdentitySecretKey, ku: KeyUpdate) -> SigningKey:
        p = self.params
        if sk.identity not in ku.active_updates:
            raise PermissionError(f"identity {sk.identity} is revoked or missing from KeyUpdate epoch {ku.epoch}")
        e_t = ku.active_updates[sk.identity]
        u_t = ku.public_u_t[sk.identity]
        sik = vec_add(sk.e_id, e_t, p.q)
        u_combined = vec_add(sk.u_id, u_t, p.q)
        return SigningKey(identity=sk.identity, epoch=ku.epoch, vector=sik, u_combined=u_combined)

    def sign(self, signing_key: SigningKey, message: object) -> Signature:
        """Paper-style Sign: y <- D, r=A y, c=H(m,r,T), z=y+sik*c."""
        p = self.params
        for _ in range(p.max_sign_attempts):
            y = self.gaussian.sample_vector(p.m)
            r = mat_vec_mul(self.mpk.A, y, p.q)
            c = hash_message_challenge(message, r, signing_key.epoch, p.challenge_mod)
            shift = vec_scalar_mul(signing_key.vector, c, p.q)
            z = vec_add(y, shift, p.q)
            # Rejection sampling + norm bound, relaxed for reference execution.
            if max_abs_centered(z, p.q) <= p.z_norm_bound and rejection_accepts(z, shift, p.q, p.gaussian_sigma, self.sign_rng):
                return Signature(identity=signing_key.identity, epoch=signing_key.epoch, message=message, z=z, r=r, c=c)

        # Deterministic fallback for tiny demo params where rejection may be strict.
        y = self.gaussian.sample_vector(p.m)
        r = mat_vec_mul(self.mpk.A, y, p.q)
        c = hash_message_challenge(message, r, signing_key.epoch, p.challenge_mod)
        z = vec_add(y, vec_scalar_mul(signing_key.vector, c, p.q), p.q)
        return Signature(identity=signing_key.identity, epoch=signing_key.epoch, message=message, z=z, r=r, c=c)

    def verify(self, sig: Signature, sk_public: IdentitySecretKey, ku: KeyUpdate) -> bool:
        """Paper-style Verify: recompute r_hat = A z - (u_id+u_T)c."""
        p = self.params
        if sig.identity != sk_public.identity or sig.epoch != ku.epoch:
            return False
        if sig.identity not in ku.public_u_t:
            return False
        if max_abs_centered(sig.z, p.q) > p.z_norm_bound:
            return False
        u_combined = vec_add(sk_public.u_id, ku.public_u_t[sig.identity], p.q)
        az = mat_vec_mul(self.mpk.A, sig.z, p.q)
        r_hat = vec_sub(az, vec_scalar_mul(u_combined, sig.c, p.q), p.q)
        if r_hat != sig.r:
            return False
        c_hat = hash_message_challenge(sig.message, r_hat, sig.epoch, p.challenge_mod)
        return c_hat == sig.c

    def agg_sign(self, signatures: List[Signature]) -> AggregateSignature:
        if not signatures:
            raise ValueError("cannot aggregate empty signature list")
        epoch = signatures[0].epoch
        if any(s.epoch != epoch for s in signatures):
            raise ValueError("all signatures must belong to same epoch")
        p = self.params
        Z = vec_sum([s.z for s in signatures], p.q, p.m)
        return AggregateSignature(
            epoch=epoch,
            signatures_count=len(signatures),
            identities=[s.identity for s in signatures],
            messages=[s.message for s in signatures],
            Z=Z,
            R=[s.r for s in signatures],
            C=[s.c for s in signatures],
        )

    def agg_verify(self, agg: AggregateSignature, public_keys: dict[str, IdentitySecretKey], ku: KeyUpdate) -> bool:
        p = self.params
        if agg.epoch != ku.epoch:
            return False
        if not (len(agg.identities) == len(agg.messages) == len(agg.R) == len(agg.C)):
            return False
        if agg.signatures_count != len(agg.identities):
            return False

        lhs = mat_vec_mul(self.mpk.A, agg.Z, p.q)
        rhs_terms = []
        seen = set()
        for identity, message, r, c in zip(agg.identities, agg.messages, agg.R, agg.C):
            # This design rejects duplicates inside one aggregate batch; this is
            # helpful for VANET replay protection and makes testing stricter.
            batch_key = (identity, str(message))
            if batch_key in seen:
                return False
            seen.add(batch_key)
            if identity not in public_keys or identity not in ku.public_u_t:
                return False
            expected_c = hash_message_challenge(message, r, agg.epoch, p.challenge_mod)
            if expected_c != c:
                return False
            u_combined = vec_add(public_keys[identity].u_id, ku.public_u_t[identity], p.q)
            rhs_terms.append(vec_add(r, vec_scalar_mul(u_combined, c, p.q), p.q))
        rhs = vec_sum(rhs_terms, p.q, p.n)
        return lhs == rhs

    def isolate_invalid_signatures(
        self, signatures: List[Signature], public_keys: dict[str, IdentitySecretKey], ku: KeyUpdate
    ) -> List[Signature]:
        """Binary-split invalid isolation after aggregate verification failure."""
        if not signatures:
            return []
        if len(signatures) == 1:
            sk = public_keys.get(signatures[0].identity)
            if sk is None or not self.verify(signatures[0], sk, ku):
                return signatures
            return []
        try:
            agg = self.agg_sign(signatures)
            if self.agg_verify(agg, public_keys, ku):
                return []
        except Exception:
            pass
        mid = len(signatures) // 2
        return self.isolate_invalid_signatures(signatures[:mid], public_keys, ku) + self.isolate_invalid_signatures(signatures[mid:], public_keys, ku)
