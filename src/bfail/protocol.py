"""B-FAIL protocol steps as pure functions (manuscript Sec. IV; docs/PROTOCOL_SPEC.md).

Every function maps inputs to outputs: no sockets, no clocks, no randomness inside.
Nonces (R_J, S_I, R1), private keys, timestamps (T1, T2, RTS, now), ΔT and the credential store
are all passed in.

RANDOMNESS: callers outside tests (``src/net/``, ``bench/``) MUST generate R_J, S_I, R1 and every
private key (PR_RA, PR_R, PR_V) with a cryptographic RNG (``secrets`` or ``Crypto.Random``).
A seeded ``random.Random`` is allowed only inside ``tests/`` for reproducibility.

Counted primitives are called only through their module attributes (``hashing.H``, ``hashing.H_q``,
``ec.mul_fixed``, ``ec.mul_var``, ``ec.add``) so that ``bfail.instrument.counting()`` sees them.

Every verification failure raises a specific exception from ``bfail.errors``; nothing returns False.

D13 (implementation only): each point is converted to affine x, y ONCE and its encodings reused
(``EncPoint``); long-lived keys carry their encodings in the state dataclasses. Every hash input is
byte-identical to the direct ``ser(P)`` / ``enc_coord(P.x)`` form (tests/test_golden.py).
"""

from __future__ import annotations

import hmac
from collections.abc import Mapping
from dataclasses import replace

import gmpy2
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.PublicKey.ECC import EccPoint
from Crypto.Signature import DSS

from . import ec, hashing, params
from .encoding import (
    EncPoint,
    as_enc,
    cat,
    dec_scalar,
    enc_id,
    enc_pin,
    enc_point,
    enc_scalar,
    enc_ts,
    ser,
    xor,
    xor_hash,
)
from .entities import (
    Msg1,
    Msg2,
    OBUState,
    RAState,
    RSUAuthState,
    RSURecord,
    RSUState,
    VehicleAuthState,
    VehicleRecord,
    VehicleSession,
)
from .errors import (
    EncodingError,
    LoginFailed,
    MDMismatch,
    MFMismatch,
    RSUKeyMismatch,
    SignatureInvalid,
    TimestampError,
    UnknownVehicle,
)

q = params.q

# --- helpers (not counted operations) -----------------------------------------------------------


def _mod_sign(h: int, k: int, pr: int) -> int:
    """(h·k + pr) mod q — the one modular mul + add per SIGN (not counted in the paper)."""
    return int((gmpy2.mpz(h) * k + pr) % q)


def _check_fresh(t: int, now: int, delta_t: int, label: str) -> None:
    diff = abs(int(now) - int(t))
    if diff > delta_t:
        raise TimestampError(f"|now - {label}| = {diff} s > ΔT = {delta_t} s")


def _in_range(k: int) -> bool:
    return 1 <= k < q


# --- RA signature ---------------------------------------------------------------------------------


def _sign_ra(ra: RAState, msg: bytes) -> bytes:
    """Sign_RA(msg).

    # INTERPRETATION: the paper does not name the RA signature algorithm; we use ECDSA-P256-SHA256
    # with deterministic nonces (RFC 6979), so this function stays pure.
    Not routed through ``ec``: registration is outside the counted operation budget.
    """
    key = ECC.construct(curve=params.CURVE_NAME, d=ra.pr_ra)
    return DSS.new(key, "deterministic-rfc6979").sign(SHA256.new(msg))


def verify_ra_sig(pu_ra: EccPoint, msg: bytes, sig: bytes) -> None:
    """Verify an RA signature (ECDSA-P256-SHA256); raises SignatureInvalid on failure."""
    px, py = pu_ra.xy  # one affine conversion (D13)
    key = ECC.construct(curve=params.CURVE_NAME, point_x=int(px), point_y=int(py))
    try:
        DSS.new(key, "fips-186-3").verify(SHA256.new(msg), sig)
    except ValueError as exc:
        raise SignatureInvalid("RA signature invalid") from exc


# --- System initialisation and registration -----------------------------------------------------


def ra_init(pr_ra: int) -> RAState:
    """Sec. IV-A: RA key pair, PU_RA = PR_RA·G."""
    return RAState(pr_ra=pr_ra, pu_ra=ec.mul_fixed(pr_ra))


def register_rsu(ra: RAState, id_r: bytes, pr_r: int, rts: int) -> tuple[RSUState, RSURecord]:
    """Sec. IV-B.1 Steps 1–3 (RSU registration).

    Step-1 (RSU): PU_R = PR_R·G; PID_R = H(ID_R ‖ PR_R); sends ⟨PID_R, PU_R, RTS⟩.
    Step-2 (RA):  C_R = H(PID_R ‖ PU_R ‖ PR_RA ‖ RTS); stores ⟨C_R, PID_R, RTS⟩;
                  σ_R = Sign_RA(PID_R ‖ C_R).
    Step-3 (RSU): stores ⟨PID_R, C_R, σ_R⟩.
    """
    id_r = enc_id(id_r)
    pu_r = ec.mul_fixed(pr_r)
    pid_r = hashing.H(cat(id_r, enc_scalar(pr_r)))
    c_r = hashing.H(cat(pid_r, ser(pu_r), enc_scalar(ra.pr_ra), enc_ts(rts)))
    record = RSURecord(c_r=c_r, pid_r=pid_r, rts=rts)
    sigma_r = _sign_ra(ra, cat(pid_r, c_r))
    rsu = RSUState(id_r=id_r, pr_r=pr_r, pu_r=pu_r, pid_r=pid_r, c_r=c_r, sigma_r=sigma_r)
    return rsu, record


def register_vehicle(
    ra: RAState, id_v: bytes, pr_v: int, pin: str, r1: bytes
) -> tuple[OBUState, VehicleRecord]:
    """Sec. IV-B.2 Steps 1–3 (vehicle registration).

    Step-1 (VEH): PU_V = PR_V·G; sends ⟨ID_V, PU_V⟩.
    Step-2 (RA):  σ_V = Sign_RA(ID_V ‖ PU_V); writes ⟨ID_V, PU_V, σ_V⟩ to the credential store
                  (TESTBED: local store replaces the blockchain); returns σ_V.
    Step-3 (VEH): PID_V = H(ID_V ‖ PR_V); M_V = H(ID_V ‖ PIN) ⊕ PR_V; N_V = R1 ⊕ H(PR_V);
                  O_V = H(PID_V ‖ PR_V ‖ R1); OBU stores ⟨PID_V, M_V, N_V, O_V⟩
                  (+ PU_V, σ_V: TESTBED ASSUMPTION, DECISIONS.md D4).
    """
    id_v = enc_id(id_v)
    if len(r1) != params.R1_LEN:
        raise EncodingError(f"R1 must be {params.R1_LEN} bytes, got {len(r1)}")
    pr_v_b = enc_scalar(pr_v)
    pu_v = ec.mul_fixed(pr_v)
    sigma_v = _sign_ra(ra, cat(id_v, ser(pu_v)))
    record = VehicleRecord(id_v=id_v, pu_v=pu_v, sigma_v=sigma_v)

    pid_v = hashing.H(cat(id_v, pr_v_b))
    m_v = xor(hashing.H(cat(id_v, enc_pin(pin))), pr_v_b)
    n_v = xor(r1, hashing.H(pr_v_b))
    o_v = hashing.H(cat(pid_v, pr_v_b, r1))
    obu = OBUState(pid_v=pid_v, m_v=m_v, n_v=n_v, o_v=o_v, pu_v=pu_v, sigma_v=sigma_v)
    return obu, record


# --- OBU login ------------------------------------------------------------------------------------


def obu_login(obu: OBUState, id_v: bytes, pin: str) -> VehicleSession:
    """Sec. IV-C: PR' = H(ID_V ‖ PIN) ⊕ M_V; R1' = N_V ⊕ H(PR'); O' = H(PID_V ‖ PR' ‖ R1').

    Raises LoginFailed if O' ≠ O_V. PR' is handled as raw bytes until O' matches, so a wrong PIN
    yields LoginFailed (never an encoding error).
    """
    id_v = enc_id(id_v)
    pr_b = xor(hashing.H(cat(id_v, enc_pin(pin))), obu.m_v)
    r1_p = xor(obu.n_v, hashing.H(pr_b))
    o_p = hashing.H(cat(obu.pid_v, pr_b, r1_p))
    # INTERPRETATION: paper text says "stored value O'"; we compare recomputed O' with stored O_V.
    if not hmac.compare_digest(o_p, obu.o_v):
        raise LoginFailed("O' != O_V")
    pr_v = dec_scalar(pr_b)
    if not _in_range(pr_v):
        raise LoginFailed("recovered PR' out of range")
    return VehicleSession(id_v=id_v, pr_v=pr_v, pu_v=obu.pu_v, pu_v_enc=obu.pu_v_enc)


# --- Failover authentication ----------------------------------------------------------------------


def vehicle_step1(
    sess: VehicleSession, pu_r: EccPoint | EncPoint, r_j: int, t1: int
) -> tuple[Msg1, VehicleAuthState]:
    """Sec. IV-D Step-1 (vehicle).

    ``pu_r`` is the target RSU's key from the beacon / static list (DECISIONS.md D3), as an
    ``EncPoint`` with its encodings precomputed where it entered (D13) or as a bare ``EccPoint``.
    X = R_J·PU_R; Y = R_J·G; TID = H(ID_V ‖ R_J); M_A = ID_V ⊕ H(X_x)[:20];
    M_B = H(PU_V ‖ ID_V ‖ X_y); M_C = TID ⊕ M_B; M_D = H(TID ‖ PU_R ‖ X ‖ T1);
    h1 = H_q(M_D ‖ TID ‖ T1); SIGN_V = (h1·R_J + PR_V) mod q.
    """
    pu_r_e = as_enc(pu_r)
    r_j_b = enc_scalar(r_j)
    t1_b = enc_ts(t1)
    x = ec.mul_var(r_j, pu_r_e.point)
    y = ec.mul_fixed(r_j)
    x_e = enc_point(x)  # D13: X_x, X_y and ser(X) from one affine conversion
    tid = hashing.H(cat(sess.id_v, r_j_b))
    m_a = xor_hash(sess.id_v, hashing.H(x_e.x))
    m_b = hashing.H(cat(sess.pu_v_enc.ser, sess.id_v, x_e.y))
    m_c = xor(tid, m_b)
    m_d = hashing.H(cat(tid, pu_r_e.ser, x_e.ser, t1_b))
    h1 = hashing.H_q(cat(m_d, tid, t1_b))
    # INTERPRETATION: the paper typesets H((M_D‖TID‖T1)·R_J + PR_V); the verification equation
    # SIGN_V·G = h1·Y + PU_V only holds for SIGN_V = (h1·R_J + PR_V) mod q.
    sign_v = _mod_sign(h1, r_j, sess.pr_v)
    msg1 = Msg1(y=y, m_a=m_a, m_c=m_c, m_d=m_d, sign_v=sign_v, pu_v=sess.pu_v, t1=t1)
    state = VehicleAuthState(
        id_v=sess.id_v, pu_r_expected=pu_r_e.point, x=x, tid=tid, t1=t1, pu_r_enc=pu_r_e, x_enc=x_e
    )
    return msg1, state


def rsu_step2(
    rsu: RSUState,
    msg1: Msg1,
    now: int,
    delta_t: int,
    store: Mapping[bytes, VehicleRecord],
    *,
    verify_record_sig: bool = False,
    pu_ra: EccPoint | None = None,
) -> RSUAuthState:
    """Sec. IV-D Step-2 (RSU).

    |now − T1| ≤ ΔT else TimestampError; X' = PR_R·Y; ID' = M_A ⊕ H(X'_x)[:20];
    look up ID' in the credential store (TESTBED: local store replaces the blockchain).
    DECISIONS.md D2: missing ID' or stored PU_V ≠ MSG1's PU_V → UnknownVehicle.
    ``verify_record_sig`` (default off; the paper does not count it) also verifies σ_V under PU_RA.
    The lookup is a single ``store.get`` so benchmarks can wrap the store to time it separately.
    """
    _check_fresh(msg1.t1, now, delta_t, "T1")
    x_p = ec.mul_var(rsu.pr_r, msg1.y)
    x_p_e = enc_point(x_p)  # D13: X'_x, X'_y and ser(X') from one affine conversion
    id_p = xor_hash(msg1.m_a, hashing.H(x_p_e.x))
    record = store.get(id_p)
    if record is None:
        raise UnknownVehicle("ID' not in credential store")
    if not ec.points_equal(record.pu_v, msg1.pu_v):
        raise UnknownVehicle("stored PU_V differs from PU_V in MSG1")
    if verify_record_sig:
        if pu_ra is None:
            raise ValueError("verify_record_sig=True requires pu_ra")
        verify_ra_sig(pu_ra, cat(record.id_v, record.pu_v_enc.ser), record.sigma_v)
    return RSUAuthState(
        id_v=id_p, pu_v=record.pu_v, x_p=x_p, t1=msg1.t1, pu_v_enc=record.pu_v_enc, x_p_enc=x_p_e
    )


def rsu_step3(rsu: RSUState, msg1: Msg1, st: RSUAuthState) -> RSUAuthState:
    """Sec. IV-D Step-3 (RSU).

    M'_B = H(PU_V ‖ ID' ‖ X'_y); TID' = M_C ⊕ M'_B;
    M'_D = H(TID' ‖ PU_R ‖ X' ‖ T1), ≠ M_D → MDMismatch;
    h1' = H_q(M'_D ‖ TID' ‖ T1); SIGN_V·G == h1'·Y + PU_V else SignatureInvalid.
    Both sides are computed explicitly (no double-scalar shortcut), matching the paper's count.
    D13: ser(PU_V) is the stored record's encoding; Step-2 already required the stored PU_V to equal
    MSG1's PU_V (D2), so the bytes are identical.
    """
    t1_b = enc_ts(st.t1)
    m_b_p = hashing.H(cat(st.pu_v_enc.ser, st.id_v, st.x_p_enc.y))
    tid_p = xor(msg1.m_c, m_b_p)
    m_d_p = hashing.H(cat(tid_p, rsu.pu_r_enc.ser, st.x_p_enc.ser, t1_b))
    if not hmac.compare_digest(m_d_p, msg1.m_d):
        raise MDMismatch("M'_D != M_D")
    h1_p = hashing.H_q(cat(m_d_p, tid_p, t1_b))
    if not _in_range(msg1.sign_v):
        raise SignatureInvalid("SIGN_V out of range [1, q-1]")
    lhs = ec.mul_fixed(msg1.sign_v)
    rhs = ec.add(ec.mul_var(h1_p, msg1.y), msg1.pu_v)
    if not ec.points_equal(lhs, rhs):
        raise SignatureInvalid("SIGN_V·G != h1'·Y + PU_V")
    return replace(st, tid_p=tid_p)


def rsu_step4(rsu: RSUState, st: RSUAuthState, s_i: int, t2: int) -> tuple[Msg2, bytes]:
    """Sec. IV-D Step-4 (RSU). Returns (MSG2, SK).

    Z = S_I·G; M_E = S_I ⊕ H(X') (full point, as published); M_F = H(TID' ‖ PU_R ‖ Z ‖ T2);
    SK = H(ID' ‖ Z ‖ X' ‖ T1 ‖ T2); h2 = H_q(M_F ‖ SK ‖ M_E ‖ T2); SIGN_R = (h2·S_I + PR_R) mod q.
    """
    if not st.tid_p:
        raise ValueError("rsu_step4 called before rsu_step3")
    s_i_b = enc_scalar(s_i)
    t1_b = enc_ts(st.t1)
    t2_b = enc_ts(t2)
    z = ec.mul_fixed(s_i)
    z_e = enc_point(z)  # D13: one affine conversion of Z
    m_e = xor(s_i_b, hashing.H(st.x_p_enc.ser))
    m_f = hashing.H(cat(st.tid_p, rsu.pu_r_enc.ser, z_e.ser, t2_b))
    sk = hashing.H(cat(st.id_v, z_e.ser, st.x_p_enc.ser, t1_b, t2_b))
    h2 = hashing.H_q(cat(m_f, sk, m_e, t2_b))
    sign_r = _mod_sign(h2, s_i, rsu.pr_r)
    msg2 = Msg2(m_e=m_e, m_f=m_f, sign_r=sign_r, pu_r=rsu.pu_r, t2=t2)
    return msg2, sk


def vehicle_step5(st: VehicleAuthState, msg2: Msg2, now: int, delta_t: int) -> bytes:
    """Sec. IV-D Step-5 (vehicle). Returns the session key SK'.

    |now − T2| ≤ ΔT else TimestampError; PU_R ≠ beacon PU_R → RSUKeyMismatch (DECISIONS.md D3);
    S' = M_E ⊕ H(X), out of range → SignatureInvalid; Z' = S'·G;
    M'_F = H(TID ‖ PU_R ‖ Z' ‖ T2), ≠ M_F → MFMismatch; SK' = H(ID_V ‖ Z' ‖ X ‖ T1 ‖ T2);
    h2' = H_q(M'_F ‖ SK' ‖ M_E ‖ T2); SIGN_R·G == h2'·Z' + PU_R else SignatureInvalid.
    D13: ser(PU_R) is the beacon key's encoding (MSG2's PU_R must equal it, D3, checked first);
    ser(X) comes from Step-1; Z' is converted once.
    """
    # INTERPRETATION: the paper omits the T2 freshness check at the vehicle; we add it and state it.
    _check_fresh(msg2.t2, now, delta_t, "T2")
    if not ec.points_equal(msg2.pu_r, st.pu_r_expected):
        raise RSUKeyMismatch("PU_R in MSG2 differs from beacon/static-list PU_R")
    t1_b = enc_ts(st.t1)
    t2_b = enc_ts(msg2.t2)
    s_p = dec_scalar(xor(msg2.m_e, hashing.H(st.x_enc.ser)))
    if not _in_range(s_p):
        raise SignatureInvalid("S' out of range [1, q-1]")
    z_p = ec.mul_fixed(s_p)
    z_p_e = enc_point(z_p)
    m_f_p = hashing.H(cat(st.tid, st.pu_r_enc.ser, z_p_e.ser, t2_b))
    if not hmac.compare_digest(m_f_p, msg2.m_f):
        raise MFMismatch("M'_F != M_F")
    sk_p = hashing.H(cat(st.id_v, z_p_e.ser, st.x_enc.ser, t1_b, t2_b))
    h2_p = hashing.H_q(cat(m_f_p, sk_p, msg2.m_e, t2_b))
    if not _in_range(msg2.sign_r):
        raise SignatureInvalid("SIGN_R out of range [1, q-1]")
    lhs = ec.mul_fixed(msg2.sign_r)
    rhs = ec.add(ec.mul_var(h2_p, z_p), msg2.pu_r)
    if not ec.points_equal(lhs, rhs):
        raise SignatureInvalid("SIGN_R·G != h2'·Z' + PU_R")
    return sk_p
