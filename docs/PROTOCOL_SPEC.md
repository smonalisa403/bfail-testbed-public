# B-FAIL protocol specification as implemented

Source: Section IV of the paper. This file is the specification that `src/bfail/` and `src/net/`
implement. No operation is added, removed or reordered. Where the paper is ambiguous, the
implementation follows ONLY the interpretation given here, and the code carries the comment
`# INTERPRETATION:` at that line.

## Parameters
- Curve: NIST P-256 (secp256r1). G = generator, q = group order (`n` of P-256), field prime p.
- H = SHA-256 (32-byte output).
- H_q(m) = int.from_bytes(H(m), "big") mod q; if result == 0 raise (negligible).

## Encodings (canonical; used for ALL hashing and XOR)
| Item | Encoding |
|---|---|
| scalar (private keys, R_J, S_I, SIGN) | 32 bytes big-endian, value in [1, q-1] |
| point P inside a hash, ser(P) | x ‖ y, each 32 bytes big-endian (64 bytes, no prefix) |
| P_x, P_y inside a hash | 32 bytes big-endian |
| point on the wire | SEC1 compressed, 33 bytes; on receive: decode, check on-curve, reject infinity |
| ID_VEH, ID_RSU | fixed 20 bytes (160 bits) |
| PIN | UTF-8 bytes |
| R1 | 32 random bytes |
| T1, T2, RTS | 4 bytes big-endian unsigned Unix seconds |
| ‖ | plain concatenation of the fixed-length encodings above |
| X ⊕ Y of different lengths | INTERPRETATION: truncate the hash to the length of the other operand (leftmost bytes) |

## System initialisation (RA)
RA key pair: PR_RA random scalar, PU_RA = PR_RA·G. RA signature `Sign_RA` = ECDSA-P256-SHA256
(INTERPRETATION: paper does not name the algorithm).

## RSU registration (Sec. IV-B.1)
1. RSU: chooses ID_R, PR_R; PU_R = PR_R·G; PID_R = H(ID_R ‖ PR_R); sends ⟨PID_R, PU_R, RTS⟩.
2. RA: C_R = H(PID_R ‖ PU_R ‖ PR_RA ‖ RTS); stores ⟨C_R, PID_R, RTS⟩; σ_R = Sign_RA(PID_R ‖ C_R).
3. RSU stores ⟨PID_R, C_R, σ_R⟩.

## Vehicle registration (Sec. IV-B.2)
1. VEH: chooses ID_V, PR_V, PIN; PU_V = PR_V·G; sends ⟨ID_V, PU_V⟩.
2. RA: σ_V = Sign_RA(ID_V ‖ PU_V); writes ⟨ID_V, PU_V, σ_V⟩ to the credential store
   (TESTBED: local store replaces the blockchain); returns σ_V.
3. VEH: PID_V = H(ID_V ‖ PR_V); M_V = H(ID_V ‖ PIN) ⊕ PR_V; picks R1;
   N_V = R1 ⊕ H(PR_V); O_V = H(PID_V ‖ PR_V ‖ R1); OBU stores ⟨PID_V, M_V, N_V, O_V⟩.

## OBU login (Sec. IV-C)
1. PR' = H(ID_V ‖ PIN) ⊕ M_V; R1' = N_V ⊕ H(PR'); O' = H(PID_V ‖ PR' ‖ R1').
2. If O' ≠ O_V → raise LoginFailed. (INTERPRETATION: paper text says "stored value O'"; compare with stored O_V.)
On success, the OBU holds PR' (= PR_V) in memory for the session.

## Failover authentication (Sec. IV-D)
Vehicle Step-1 (inputs: R_J, T1):
- X = R_J·PU_R ; Y = R_J·G
- TID = H(ID_V ‖ R_J)
- M_A = ID_V ⊕ H(X_x)[:20]
- M_B = H(PU_V ‖ ID_V ‖ X_y)          (PU_V hashed as ser(PU_V))
- M_C = TID ⊕ M_B
- M_D = H(TID ‖ ser(PU_R) ‖ ser(X) ‖ T1)
- h1 = H_q(M_D ‖ TID ‖ T1)
- SIGN_V = (h1·R_J + PR_V) mod q
  INTERPRETATION: paper typesets H((M_D‖TID‖T1)·R_J + PR_V); the verification equation
  SIGN_V·G = h1·Y + PU_V only holds for the form above.
- MSG1 = ⟨Y, M_A, M_C, M_D, SIGN_V, PU_V, T1⟩

RSU Step-2 (inputs: MSG1, now):
- |now − T1| ≤ ΔT else TimestampError
- X' = PR_R·Y ; ID' = M_A ⊕ H(X'_x)[:20]
- lookup ⟨ID', PU_V⟩ in credential store else UnknownVehicle
  (this lookup is timed separately; by default σ_V is NOT verified — the paper does not count it;
   optional flag `verify_record_sig` for a separate measurement)

RSU Step-3:
- M'_B = H(PU_V ‖ ID' ‖ X'_y) ; TID' = M_C ⊕ M'_B
- M'_D = H(TID' ‖ ser(PU_R) ‖ ser(X') ‖ T1); if M'_D ≠ M_D → MDMismatch
- h1' = H_q(M'_D ‖ TID' ‖ T1); check SIGN_V·G == h1'·Y + PU_V else SignatureInvalid
  (both sides computed explicitly; no double-scalar shortcut — matches the paper's operation count)

RSU Step-4 (inputs: S_I, T2):
- Z = S_I·G
- M_E = S_I ⊕ H(ser(X'))        (NOTE: full point here, x-coordinate only in M_A — kept as published)
- M_F = H(TID' ‖ ser(PU_R) ‖ ser(Z) ‖ T2)
- SK = H(ID' ‖ ser(Z) ‖ ser(X') ‖ T1 ‖ T2)
- h2 = H_q(M_F ‖ SK ‖ M_E ‖ T2)
- SIGN_R = (h2·S_I + PR_R) mod q
- MSG2 = ⟨M_E, M_F, SIGN_R, PU_R, T2⟩

Vehicle Step-5 (inputs: MSG2, now):
- |now − T2| ≤ ΔT else TimestampError  (INTERPRETATION: paper omits this check; added and stated)
- S' = M_E ⊕ H(ser(X)); if S' == 0 or S' ≥ q → SignatureInvalid
- Z' = S'·G
- M'_F = H(TID ‖ ser(PU_R) ‖ ser(Z') ‖ T2); if ≠ M_F → MFMismatch
- SK' = H(ID_V ‖ ser(Z') ‖ ser(X) ‖ T1 ‖ T2)
- h2' = H_q(M'_F ‖ SK' ‖ M_E ‖ T2); check SIGN_R·G == h2'·Z' + PU_R else SignatureInvalid
- session key = SK' (tests assert SK' == SK)

## Operation counts of the implementation (tests count calls via an instrumented backend)
- Vehicle (Steps 1+5): 9 Th, 5 Tecm (fixed-base: Y, Z', SIGN_R·G; variable-base: X, h2'·Z'), 1 Teca
- RSU (Steps 2–4): 8 Th, 4 Tecm (fixed-base: SIGN_V·G, Z; variable-base: X', h1'·Y), 1 Teca
- Login: 3 Th
- Plus non-counted: 1 modular mul + add mod q per SIGN, point decode/validate per received point.

## Wire format (TCP)
Frame = 1-byte message type ‖ 2-byte big-endian length ‖ body; body = concatenation of the fixed encodings in
message order. MSG1 = 33+20+32+32+32+33+4 = 186 bytes body; MSG2 = 32+32+32+33+4 = 133 bytes body.
`bench/wire_sizes.py` confirms these sizes from real frames.

## Failover testbed additions (not part of the paper's cryptography)
- Vehicle sends a 1-byte heartbeat to the serving RSU every `hb_interval_ms`; failure declared after
  `hb_miss_count` missed replies.
- Backup RSU advertises ⟨RSU id, PU_R⟩ via a UDP beacon (or static list in config); authenticity of PU_R is
  assumed (testbed assumption).
- Credential store: `dict` (default) and `sqlite3` (scale test), both preloaded by the RA script.
