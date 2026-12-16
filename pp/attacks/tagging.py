"""
Attack: a malicious issuer tries to link each redemption back to its issuance
session by giving different clients different keys.

Four scenarios (these are experiments E1-E4 in the report):

  E1  honest           one key k, valid DLEQ               -> cannot link
  E2  per-user, no proof   secret k_u per user, no DLEQ    -> links 100%
  E3  per-user, shared pk  secret k_u, DLEQ vs one pk      -> clients ABORT
  E4  per-user, per-user pk secret k_u, DLEQ vs pk_u=k_u*G -> links 100%

The point of the pair E3/E4: the DLEQ proof alone does NOT stop the attack.
It only binds the response to whatever pk THIS client was shown. If the issuer
shows each client its own pk_u, every proof verifies and linking still works.
Only a key-consistency mechanism (all clients confirm they see the same pk)
closes it -- which is why RFC 9576 makes key consistency an architectural
requirement, outside the issuance protocol.

"Linking" = given a redeemed (token_input t, token), recover which issuance
session it came from, by finding which per-session key k_u satisfies
token == Hash(t, k_u * HashToGroup(t)).
"""
from __future__ import annotations

import random
from dataclasses import dataclass

from ..groups import Group
from .. import oprf, dleq


@dataclass
class Result:
    scenario: str
    n_users: int
    completed: int          # how many clients accepted and produced a token
    linked: int             # how many redemptions correctly linked to session
    link_rate: float        # linked / completed  (identification accuracy)
    note: str


def _link_rate(g, keys_by_session, redemptions):
    """redemptions: list of (true_session, t, token). Issuer guesses session by key."""
    linked = 0
    for true_session, t, token in redemptions:
        P = g.hash_to_group(t, oprf._h2g_dst(g))
        matches = [u for u, k in keys_by_session.items()
                   if oprf.verify_finalize(g, k, t, token)]
        # if a unique key matches, that identifies the session
        if len(matches) == 1 and matches[0] == true_session:
            linked += 1
        elif len(matches) > 1:
            # ambiguous: count a random guess among the matching sessions
            linked += 1.0 / len(matches) if true_session in matches else 0.0
    return linked


def run(group: Group, n_users: int = 20, scenario: str = "E1", seed: int = 0) -> Result:
    g = group
    rng = random.Random(seed)
    ctx = oprf.context_string(g)

    # honest/published key
    k0, pk0 = oprf.derive_key_pair(g, b"issuer-master-seed", b"pp")

    keys_by_session = {}
    pk_shown = {}
    for u in range(n_users):
        if scenario in ("E2", "E3", "E4"):
            k_u = g.random_scalar()          # distinct per-user key
        else:
            k_u = k0                          # E1: everyone gets the same key
        keys_by_session[u] = k_u
        if scenario == "E4":
            pk_shown[u] = g.scalar_base_mul(k_u)   # issuer shows each client its own pk
        else:
            pk_shown[u] = pk0                       # single published pk

    completed = 0
    redemptions = []
    for u in range(n_users):
        t = f"user{u}-nonce{rng.randrange(10**9)}".encode()
        br = oprf.blind(g, t)
        k_u = keys_by_session[u]
        D = g.scalar_mul(k_u, br.blinded_element)

        accept = True
        if scenario == "E2":
            accept = True                      # client does not check a proof
        else:
            # issuer proves with the key it actually used, against the pk it showed
            proof = dleq.prove(g, ctx, k_u, pk_shown[u], [br.blinded_element], [D],
                               dleq.WeightMode.PER_ELEMENT)
            accept = oprf.client_verify_batch(g, pk_shown[u], [br.blinded_element], [D],
                                              proof, dleq.WeightMode.PER_ELEMENT)
        if not accept:
            continue
        completed += 1
        token = oprf.finalize(g, t, br.blind, D)
        redemptions.append((u, t, token))

    rng.shuffle(redemptions)
    linked = _link_rate(g, keys_by_session, redemptions)
    rate = (linked / completed) if completed else 0.0

    notes = {
        "E1": "single key: all tokens verify under k0, redemption reveals nothing.",
        "E2": "no proof checked: issuer links every redemption by its per-user key.",
        "E3": "shared pk: proofs under k_u fail against pk0, clients abort -> no leak.",
        "E4": "per-user pk: every proof verifies, linking succeeds; needs key consistency.",
    }
    return Result(scenario, n_users, completed, round(linked, 2), round(rate, 4), notes[scenario])
