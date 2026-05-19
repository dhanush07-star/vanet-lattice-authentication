from __future__ import annotations
import random
from typing import Iterable, List, Tuple
from .parameters import DEFAULT_PARAMS, LatticeParams
from .hash_utils import hash_to_small_vector, hash_message_challenge
from .matrix_ops import mat_vec_mul, vec_add, vec_scalar_mul, vec_sum
from .types import (
    PublicParams,
    MasterPublicKey,
    MasterSecretKey,
    IdentitySecretKey,
    KeyUpdate,
    SigningKey,
    Signature,
    AggregateSignature,
)


class PrototypeCryptoCore:
    """Executable research prototype for the VANET batch-auth flow.

    This class preserves the paper-level flow:
        Setup -> KeyExt -> KeyUpdate -> GenSignKey -> Sign -> Verify -> AggSign -> AggVerify

    Security warning:
        This prototype uses a simulated programmable hash/preimage approach so the algebraic
        verification equations work without implementing production TrapGen/SamplePre.
        It is correct for system integration and testing, not cryptographically secure.
    """

    def __init__(self, params: LatticeParams = DEFAULT_PARAMS, seed: int = 42):
        self.params = params
        self.rng = random.Random(seed)
        self.pp, self.mpk, self.msk = self.setup()

    def setup(self) -> Tuple[PublicParams, MasterPublicKey, MasterSecretKey]:
        p = self.params
        A = [[self.rng.randrange(0, p.q) for _ in range(p.m)] for _ in range(p.n)]
        pp = PublicParams(n=p.n, m=p.m, q=p.q, c_mod=p.c_mod)
        mpk = MasterPublicKey(A=A)
        msk = MasterSecretKey(seed="prototype-trapdoor-placeholder")
        return pp, mpk, msk

    def key_ext(self, identity: str) -> IdentitySecretKey:
        p = self.params
        e_id = hash_to_small_vector(f"sk:{identity}", p.m, p.small_bound)
        u_id = mat_vec_mul(self.mpk.A, e_id, p.q)
        return IdentitySecretKey(identity=identity, e_id=e_id, u_id=u_id)

    def key_update(self, identities: Iterable[str], revoked: Iterable[str], epoch: int) -> KeyUpdate:
        p = self.params
        revoked_set = set(revoked)
        active_updates = {}
        public_u_t = {}
        for identity in identities:
            if identity in revoked_set:
                continue
            e_t = hash_to_small_vector(f"ku:{identity}:{epoch}", p.m, p.small_bound)
            u_t = mat_vec_mul(self.mpk.A, e_t, p.q)
            active_updates[identity] = e_t
            public_u_t[identity] = u_t
        return KeyUpdate(
            epoch=epoch,
            active_updates=active_updates,
            public_u_t=public_u_t,
            revoked=sorted(revoked_set),
        )

    def gen_sign_key(self, sk: IdentitySecretKey, ku: KeyUpdate) -> SigningKey:
        p = self.params
        if sk.identity not in ku.active_updates:
            raise PermissionError(f"identity {sk.identity} is revoked or missing from KeyUpdate epoch {ku.epoch}")
        e_t = ku.active_updates[sk.identity]
        u_t = ku.public_u_t[sk.identity]
        vector = vec_add(sk.e_id, e_t, p.q)
        u_combined = vec_add(sk.u_id, u_t, p.q)
        return SigningKey(identity=sk.identity, epoch=ku.epoch, vector=vector, u_combined=u_combined)

    def sign(self, signing_key: SigningKey, message: object) -> Signature:
        p = self.params
        y = hash_to_small_vector(f"y:{signing_key.identity}:{signing_key.epoch}:{message}", p.m, p.small_bound)
        r = mat_vec_mul(self.mpk.A, y, p.q)
        c = hash_message_challenge(message, r, signing_key.epoch, p.c_mod)
        z = vec_add(y, vec_scalar_mul(signing_key.vector, c, p.q), p.q)
        return Signature(
            identity=signing_key.identity,
            epoch=signing_key.epoch,
            message=message,
            z=z,
            r=r,
            c=c,
        )

    def verify(self, sig: Signature, sk_public: IdentitySecretKey, ku: KeyUpdate) -> bool:
        p = self.params
        if sig.identity != sk_public.identity:
            return False
        if sig.epoch != ku.epoch:
            return False
        if sig.identity not in ku.public_u_t:
            return False
        expected_c = hash_message_challenge(sig.message, sig.r, sig.epoch, p.c_mod)
        if expected_c != sig.c:
            return False
        lhs = mat_vec_mul(self.mpk.A, sig.z, p.q)
        u_combined = vec_add(sk_public.u_id, ku.public_u_t[sig.identity], p.q)
        rhs = vec_add(sig.r, vec_scalar_mul(u_combined, sig.c, p.q), p.q)
        return lhs == rhs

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
        lhs = mat_vec_mul(self.mpk.A, agg.Z, p.q)
        rhs_terms = []
        for identity, message, r, c in zip(agg.identities, agg.messages, agg.R, agg.C):
            if identity not in public_keys or identity not in ku.public_u_t:
                return False
            expected_c = hash_message_challenge(message, r, agg.epoch, p.c_mod)
            if expected_c != c:
                return False
            u_combined = vec_add(public_keys[identity].u_id, ku.public_u_t[identity], p.q)
            rhs_terms.append(vec_add(r, vec_scalar_mul(u_combined, c, p.q), p.q))
        rhs = vec_sum(rhs_terms, p.q, p.n)
        return lhs == rhs
