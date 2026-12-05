# -*- coding: utf-8 -*-
"""Protected checker for the Bitcoin mass-migration challenge, version 2.

Reads one migration protocol (JSON on stdin), checks it in a symbolic model
against an adversary that gains a discrete-log oracle, and meters its cost in
Bitcoin block weight. Standard library only; no network; no submitted code is
executed: the protocol is data in a small term language.

The model, the term language and every constant below are stated in rules.md.
A pass means "the search found no attack in this model", not "secure on mainnet".

Changes from version 1, each from the adversarial review of 5 December 2026:
  - the oracle applies to any secret key, not only to atoms (PK(H(r)) used to pass);
  - an elliptic-curve signature gives away its public key (key recovery);
  - an in-place spend always carries today's witness (public key and signature),
    because a soft fork cannot waive today's rule, and that weight is charged;
  - each posted hash names its own batch size; there is no global batch size;
  - check expressions may use only H, PK and PQPK;
  - the search has a step budget and rejects a rule it cannot finish;
  - the rush before the sunset is reported in blocks as a second score.
"""
import json
import sys
from fractions import Fraction
from itertools import product

# --------------------------------------------------------------------------
# Reference population and weights (all in weight units, WU; 4 WU = 1 vbyte)
# --------------------------------------------------------------------------
N_TOTAL = 164079624            # unspent outputs, blockchain.com series, 22 Nov 2026
N_EXPOSED = 56115231           # 34.2% (P2TR share by count, mempool.space, Apr 2025)
N_HIDDEN = N_TOTAL - N_EXPOSED  # 107,964,393
N_CLASS = {"hidden": N_HIDDEN, "exposed": N_EXPOSED}

BLOCK_WU = 4000000
BLOCKS_PER_DAY = 144
DAY_WU = BLOCK_WU * BLOCKS_PER_DAY      # 576,000,000

# Today's whole input: outpoint, empty scriptSig, sequence (41 B x 4 = 164) plus
# today's witness. hidden = P2WPKH (signature and public key, 108 WU of witness);
# exposed = P2TR key path (one signature, 66 WU of witness).
LEGACY_INPUT = {"hidden": 272, "exposed": 230}
NEW_OUTPUT = 172               # 43-byte output with a 34-byte script, x 4
ROOT_WU = 128                  # a 32-byte root kept by every node: 4 WU per byte
MAX_LOG2_BATCH = 40

SIZE = {"PK": 33, "ECSIG": 64, "PQPK": 48, "PQSIG": 548, "H": 32}
ATOM_SIZE = 32                 # a revealed secret
OWNER_ATOMS = ("sk", "q", "q2", "r", "r2", "r3")
ADV_ATOMS = ("ka", "ra")
ARITY = {"PK": 1, "PQPK": 1, "ECSIG": 2, "PQSIG": 2}
CHECK_FUNCS = ("H", "PK", "PQPK")
RESERVED = set(OWNER_ATOMS) | set(ADV_ATOMS) | {"tx", "tx_adv", "keyhash", "pubkey", "legacysig"}
MAX_TERM_NODES = 64
SEARCH_BUDGET = 400000


class SpecError(Exception):
    pass


# --------------------------------------------------------------------------
# Terms: ("a", name) atom, ("v", name) variable, ("f", name, (args...))
# --------------------------------------------------------------------------
def A(name):
    return ("a", name)


def V(name):
    return ("v", name)


def F(name, *args):
    return ("f", name, tuple(args))


def tokenize(text):
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t":
            i += 1
        elif c in "(),":
            out.append(c)
            i += 1
        elif c.isascii() and (c.isalnum() or c == "_"):
            j = i
            while j < n and text[j].isascii() and (text[j].isalnum() or text[j] == "_"):
                j += 1
            out.append(text[i:j])
            i = j
        else:
            raise SpecError("bad character in term: %r" % c)
    return out


def parse_term(text, env, funcs=None):
    """env maps identifiers to terms. Unknown identifiers are errors."""
    toks = tokenize(text)
    pos = [0]
    count = [0]

    def node():
        count[0] += 1
        if count[0] > MAX_TERM_NODES:
            raise SpecError("term too large")
        if pos[0] >= len(toks):
            raise SpecError("unexpected end of term")
        t = toks[pos[0]]
        pos[0] += 1
        if t in "(),":
            raise SpecError("unexpected %r" % t)
        if pos[0] < len(toks) and toks[pos[0]] == "(":
            pos[0] += 1
            args = []
            if pos[0] < len(toks) and toks[pos[0]] == ")":
                raise SpecError("empty argument list")
            while True:
                args.append(node())
                if pos[0] >= len(toks):
                    raise SpecError("missing )")
                if toks[pos[0]] == ",":
                    pos[0] += 1
                    continue
                if toks[pos[0]] == ")":
                    pos[0] += 1
                    break
                raise SpecError("expected , or )")
            if t == "H":
                if not 1 <= len(args) <= 6:
                    raise SpecError("H takes 1 to 6 arguments")
            elif t in ARITY:
                if len(args) != ARITY[t]:
                    raise SpecError("%s takes %d argument(s)" % (t, ARITY[t]))
            else:
                raise SpecError("unknown function %r" % t)
            if funcs is not None and t not in funcs:
                raise SpecError("a check may use only H, PK and PQPK, not %s" % t)
            return F(t, *args)
        if t in env:
            return env[t]
        raise SpecError("unknown name %r" % t)

    term = node()
    if pos[0] != len(toks):
        raise SpecError("trailing text in term")
    return term


def split_top(text, sep, expect):
    parts, depth, cur = [], 0, []
    for c in text:
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        if c == sep and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
    parts.append("".join(cur).strip())
    if expect is not None and len(parts) != expect:
        raise SpecError("expected %d parts separated by %r" % (expect, sep))
    return parts


def subterms(t):
    yield t
    if t[0] == "f":
        for a in t[2]:
            for s in subterms(a):
                yield s


def has_atom(t, name):
    return any(s == A(name) for s in subterms(t))


def term_size(t):
    """Bytes a term occupies when it is revealed."""
    if t[0] == "a":
        return 0 if t[1] in ("tx", "tx_adv") else ATOM_SIZE
    return SIZE[t[1]]


def show(t):
    if t[0] in ("a", "v"):
        return t[1]
    return "%s(%s)" % (t[1], ",".join(show(a) for a in t[2]))


# --------------------------------------------------------------------------
# Unification
# --------------------------------------------------------------------------
def walk(t, s):
    while t[0] == "v" and t[1] in s:
        t = s[t[1]]
    return t


def resolve(t, s):
    t = walk(t, s)
    if t[0] == "f":
        return ("f", t[1], tuple(resolve(a, s) for a in t[2]))
    return t


def occurs(name, t, s):
    t = walk(t, s)
    if t[0] == "v":
        return t[1] == name
    if t[0] == "f":
        return any(occurs(name, a, s) for a in t[2])
    return False


def unify(x, y, s):
    """Returns an extended substitution or None."""
    x, y = walk(x, s), walk(y, s)
    if x == y:
        return s
    if x[0] == "v":
        if occurs(x[1], y, s):
            return None
        s2 = dict(s)
        s2[x[1]] = y
        return s2
    if y[0] == "v":
        return unify(y, x, s)
    if x[0] == "f" and y[0] == "f" and x[1] == y[1] and len(x[2]) == len(y[2]):
        for p, q in zip(x[2], y[2]):
            s = unify(p, q, s)
            if s is None:
                return None
        return s
    return None


def free_vars(t, s, acc):
    t = walk(t, s)
    if t[0] == "v":
        acc.add(t[1])
    elif t[0] == "f":
        for a in t[2]:
            free_vars(a, s, acc)


def is_ground(t):
    return not any(s[0] == "v" for s in subterms(t))


# --------------------------------------------------------------------------
# What the adversary can compute
# --------------------------------------------------------------------------
def can(t, k):
    """Can the adversary build ground term t from the closed knowledge set k?"""
    if t in k:
        return True
    if t[0] == "a":
        return t[1] in ADV_ATOMS or t[1] == "tx_adv"
    if t[0] == "f":
        return all(can(a, k) for a in t[2])
    return False


def close(known, oracle):
    """Close a knowledge set under key recovery and, with the oracle, discrete log.

    Recovery: an elliptic-curve signature on a message the adversary knows gives
    away the public key it verifies under. Oracle: a public key gives away its
    secret key, whatever term that key is.
    """
    k = set(known)
    changed = True
    while changed:
        changed = False
        for t in list(k):
            if t[0] != "f":
                continue
            if t[1] == "ECSIG" and can(t[2][1], k):
                pk = F("PK", t[2][0])
                if pk not in k:
                    k.add(pk)
                    changed = True
            if oracle and t[1] == "PK" and t[2][0] not in k:
                k.add(t[2][0])
                changed = True
    return frozenset(k)


# --------------------------------------------------------------------------
# One class of legacy output
# --------------------------------------------------------------------------
WHEN_ENTRY = ("pre", "post")
WHEN_CHECK = ("pre_sunset", "aged", "any")
CHECK_KINDS = ("eq", "ecverify", "pqverify", "committed")


def parse_class(cls, spec):
    """spec: dict with mode, entries, fields, checks (lists of strings)."""
    mode = spec["mode"]
    if mode == "sweep":
        if spec["entries"] or spec["fields"] or spec["checks"]:
            raise SpecError("%s: sweep takes no entries, fields or checks" % cls)
        return {"mode": "sweep"}
    if mode != "inplace":
        raise SpecError("%s: unknown mode" % cls)

    owner_env = dict((a, A(a)) for a in OWNER_ATOMS)
    owner_env["tx"] = A("tx")

    entries = []
    for raw in spec["entries"]:
        when, k, text = split_top(raw, "|", 3)
        if when not in WHEN_ENTRY:
            raise SpecError("%s: bad entry header %r" % (cls, raw))
        if not (k.isascii() and k.isdigit() and len(k) <= 2 and int(k) <= MAX_LOG2_BATCH):
            raise SpecError("%s: batch size must be an integer log2 from 0 to %d" % (cls, MAX_LOG2_BATCH))
        term = parse_term(text, owner_env)
        if when == "pre" and has_atom(term, "tx"):
            raise SpecError("%s: an entry posted before the sunset cannot name the spending transaction" % cls)
        if term[0] != "f" or term[1] != "H":
            raise SpecError("%s: an entry must be a hash H(...)" % cls)
        entries.append((when, int(k), term))

    # Today's witness, which a soft fork cannot waive.
    legacy_names = (["pubkey"] if cls == "hidden" else []) + ["legacysig"]
    fields = {"legacysig": F("ECSIG", A("sk"), A("tx"))}
    if cls == "hidden":
        fields["pubkey"] = F("PK", A("sk"))
    order = []
    for raw in spec["fields"]:
        name, text = split_top(raw, "=", 2)
        if not (name.isascii() and name.isidentifier() and name.islower()) or name in RESERVED \
                or name.startswith("__") or name in fields:
            raise SpecError("%s: bad or duplicate field name %r" % (cls, name))
        term = parse_term(text, owner_env)
        if term == A("tx"):
            raise SpecError("%s: tx is implicit, not a witness field" % cls)
        fields[name] = term
        order.append(name)

    # check expressions: witness fields are variables; public data are constants
    cenv = dict((n, V(n)) for n in order)
    cenv["tx"] = V("__tx")
    cenv["keyhash"] = F("H", F("PK", A("sk")))
    cenv["legacysig"] = V("legacysig")
    cenv["pubkey"] = V("pubkey") if cls == "hidden" else F("PK", A("sk"))

    checks = []
    if cls == "hidden":
        checks.append(("eq", F("H", V("pubkey")), cenv["keyhash"]))
    checks.append(("ecverify", cenv["pubkey"], V("__tx"), V("legacysig")))
    n_implicit = len(checks)
    for raw in spec["checks"]:
        raw = raw.strip()
        if "(" not in raw or not raw.endswith(")"):
            raise SpecError("%s: bad check %r" % (cls, raw))
        kind = raw[:raw.index("(")].strip()
        body = raw[raw.index("(") + 1:-1]
        if kind not in CHECK_KINDS:
            raise SpecError("%s: unknown check %r" % (cls, kind))
        if kind == "eq":
            a, b = split_top(body, ",", 2)
            checks.append(("eq", parse_term(a, cenv, CHECK_FUNCS), parse_term(b, cenv, CHECK_FUNCS)))
        elif kind in ("ecverify", "pqverify"):
            p, m, sg = split_top(body, ",", 3)
            checks.append((kind, parse_term(p, cenv, CHECK_FUNCS), parse_term(m, cenv, CHECK_FUNCS),
                           parse_term(sg, cenv, CHECK_FUNCS)))
        else:
            parts = split_top(body, ",", None)
            if len(parts) < 2:
                raise SpecError("%s: committed needs when and a value" % cls)
            when = parts[0]
            if when not in WHEN_CHECK:
                raise SpecError("%s: bad committed header" % cls)
            checks.append(("committed", when, parse_term(",".join(parts[1:]), cenv, CHECK_FUNCS)))
    used = set()
    for c in checks[n_implicit:]:
        for part in c[1:]:
            if isinstance(part, tuple):
                free_vars(part, {}, used)
    for n in order:
        if n not in used:
            raise SpecError("%s: witness field %r is never checked" % (cls, n))
    return {"mode": "inplace", "entries": entries, "fields": fields, "legacy": legacy_names,
            "order": order, "wit": legacy_names + order, "checks": checks, "n_implicit": n_implicit}


def timing_ok(check_when, entry_when):
    if check_when == "pre_sunset":
        return entry_when == "pre"
    return True   # aged: the owner waits D blocks; any: always


def honest_run(cls, p):
    """Liveness. Returns (reason or None, batch log2 used by each committed check)."""
    s = dict((n, p["fields"][n]) for n in p["wit"])
    s["__tx"] = A("tx")
    paths = []
    for c in p["checks"]:
        if c[0] == "eq":
            if resolve(c[1], s) != resolve(c[2], s):
                return "owner's witness fails an eq check", paths
        elif c[0] in ("ecverify", "pqverify"):
            pk, msg, sig = resolve(c[1], s), resolve(c[2], s), resolve(c[3], s)
            sname, kname = ("ECSIG", "PK") if c[0] == "ecverify" else ("PQSIG", "PQPK")
            if not (sig[0] == "f" and sig[1] == sname and sig[2][1] == msg and F(kname, sig[2][0]) == pk):
                return "owner's witness fails %s" % c[0], paths
        else:
            v = resolve(c[2], s)
            ks = [k for when, k, t in p["entries"] if t == v and timing_ok(c[1], when)]
            if not ks:
                return "owner posted no entry matching committed(%s,...)" % c[1], paths
            paths.append(min(ks))
    return None, paths


class Budget(object):
    def __init__(self, n):
        self.left = n

    def spend(self, cls):
        self.left -= 1
        if self.left < 0:
            raise SpecError("%s: rule is too large to search" % cls)


def find_attack(cls, p):
    """Search for a spend of the output by the adversary. Returns a description or None."""
    public = {F("H", F("PK", A("sk")))}
    if cls == "exposed":
        public.add(F("PK", A("sk")))
    pre_vals = set(t for when, k, t in p["entries"] if when == "pre")
    post_vals = set(t for when, k, t in p["entries"] if when == "post")
    k_pre = close(public | pre_vals, False)
    k_early = close(public | pre_vals | post_vals, True)
    k_late = close(public | pre_vals | post_vals | set(p["fields"].values()) | {A("tx")}, True)

    def stage_ok(when, term):
        if when == "pre_sunset":
            return can(term, k_pre)
        if when == "aged":
            return can(term, k_pre) or can(term, k_early)
        return can(term, k_late)

    budget = Budget(SEARCH_BUDGET)
    fresh = [0]

    def newvar():
        fresh[0] += 1
        return V("__x%d" % fresh[0])

    checks = p["checks"]
    solutions = []

    def go(i, s, obligations):
        if solutions:
            return
        budget.spend(cls)
        if i == len(checks):
            finish(s, obligations)
            return
        c = checks[i]
        if c[0] == "eq":
            s2 = unify(c[1], c[2], s)
            if s2 is not None:
                go(i + 1, s2, obligations)
        elif c[0] in ("ecverify", "pqverify"):
            sname, kname = ("ECSIG", "PK") if c[0] == "ecverify" else ("PQSIG", "PQPK")
            x = newvar()
            s2 = unify(c[3], F(sname, x, c[2]), s)
            if s2 is not None:
                s2 = unify(c[1], F(kname, x), s2)
            if s2 is not None:
                go(i + 1, s2, obligations)
        else:
            when, val = c[1], c[2]
            for ewhen, _, eterm in p["entries"]:         # reuse one of the owner's entries
                if timing_ok(when, ewhen):
                    s2 = unify(val, eterm, s)
                    if s2 is not None:
                        go(i + 1, s2, obligations)
                        if solutions:
                            return
            go(i + 1, s, obligations + [(when, val)])    # or post one of its own

    def finish(s, obligations):
        names = set()
        for n in p["wit"]:
            free_vars(V(n), s, names)
        for _, val in obligations:
            free_vars(val, s, names)
        names = sorted(names)
        if len(names) > 4:
            raise SpecError("%s: rule leaves too many unconstrained values to search" % cls)
        # Values for what the checks leave open. Anything the adversary holds or can
        # name: its own secrets first, then every piece of every term it has seen.
        pool = set()
        for t in k_late:
            pool.update(subterms(t))
        for a in ADV_ATOMS:
            pool.update([A(a), F("PK", A(a)), F("PQPK", A(a)), F("H", A(a))])
        pool.add(A("tx_adv"))
        first = (A("ka"), A("ra"), A("tx_adv"))
        pool = sorted(pool, key=lambda t: (0 if t in first else 1, show(t)))
        for combo in product(pool, repeat=len(names)):
            budget.spend(cls)
            s2 = dict(s)
            for n, t in zip(names, combo):
                s2[n] = t
            wit = dict((n, resolve(V(n), s2)) for n in p["wit"])
            if not all(is_ground(t) and can(t, k_late) for t in wit.values()):
                continue
            vals = [(when, resolve(val, s2)) for when, val in obligations]
            if not all(is_ground(v) and stage_ok(when, v) for when, v in vals):
                continue
            posted = ["%s:%s" % (when, show(v)) for when, v in vals]
            solutions.append("adversary spends with " + "; ".join("%s=%s" % (n, show(wit[n])) for n in p["wit"])
                             + ((" after posting " + ", ".join(posted)) if posted else ""))
            return

    go(0, {"__tx": A("tx_adv")}, [])
    return solutions[0] if solutions else None


# --------------------------------------------------------------------------
# Cost
# --------------------------------------------------------------------------
def item_wu(nbytes):
    return nbytes + (1 if nbytes < 253 else 3)


NATIVE_PQ_SPEND = 164 + 1 + item_wu(SIZE["PQSIG"]) + item_wu(SIZE["PQPK"])   # 765


def class_cost(cls, p, paths):
    """Returns (rush_total, post_total) in WU for the whole class population."""
    n = N_CLASS[cls]
    if p["mode"] == "sweep":
        return n * (LEGACY_INPUT[cls] + NEW_OUTPUT), n * NATIVE_PQ_SPEND
    rush = post = 0
    for when, k, term in p["entries"]:
        roots = -(-n // (1 << k))
        if when == "pre":
            rush += roots * ROOT_WU
        else:
            post += roots * ROOT_WU
    spend = LEGACY_INPUT[cls] + sum(item_wu(term_size(p["fields"][f])) for f in p["order"])
    for k in paths:
        if k > 0:
            spend += item_wu(32 * k)
    post += n * spend
    return rush, post


def rounded(fr, places):
    """Round a non-negative Fraction half up to the given decimals, as a float."""
    scale = 10 ** places
    return int(fr * scale + Fraction(1, 2)) / float(scale)


def evaluate(inp):
    out = {"passed": False, "lifetime_wu_per_coin": 0.0, "rush_blocks": 0.0,
           "rush_block_days": 0.0, "rush_wu_per_coin": 0.0, "spend_wu_per_coin": 0.0,
           "hidden_wu_per_coin": 0.0, "exposed_wu_per_coin": 0.0, "lifetime_block_days": 0.0,
           "live_hidden": False, "live_exposed": False, "safe_hidden": False, "safe_exposed": False,
           "needs_sunset_before_q": False, "needs_inclusion_within_d": False, "uses_pq_signature": False,
           "owner_steps_after_sunset": 0, "owners_acting_before_sunset": 0.0, "message": ""}
    try:
        parsed = {}
        for cls in ("hidden", "exposed"):
            parsed[cls] = parse_class(cls, {
                "mode": inp[cls + "_mode"], "entries": inp[cls + "_entries"],
                "fields": inp[cls + "_fields"], "checks": inp[cls + "_checks"]})
        notes = []
        steps = 1
        acting = 0
        paths = {}
        for cls in ("hidden", "exposed"):
            p = parsed[cls]
            if p["mode"] == "sweep":
                out["live_" + cls] = out["safe_" + cls] = True
                out["needs_sunset_before_q"] = True
                out["uses_pq_signature"] = True
                acting += N_CLASS[cls]
                continue
            why, paths[cls] = honest_run(cls, p)
            out["live_" + cls] = why is None
            if why:
                notes.append("%s: %s" % (cls, why))
                continue
            attack = find_attack(cls, p)
            out["safe_" + cls] = attack is None
            if attack:
                notes.append("%s: %s" % (cls, attack))
            for c in p["checks"]:
                if c[0] == "committed" and c[1] == "pre_sunset":
                    out["needs_sunset_before_q"] = True
                if c[0] == "committed" and c[1] == "aged":
                    out["needs_inclusion_within_d"] = True
                if c[0] == "pqverify":
                    out["uses_pq_signature"] = True
            if any(when == "post" for when, _, _ in p["entries"]):
                steps = 2
            if any(when == "pre" for when, _, _ in p["entries"]):
                acting += N_CLASS[cls]
        out["owner_steps_after_sunset"] = steps
        ok = all(out[k] for k in ("live_hidden", "live_exposed", "safe_hidden", "safe_exposed"))
        if ok:
            rush = post = 0
            for cls in ("hidden", "exposed"):
                r, q = class_cost(cls, parsed[cls], paths.get(cls, []))
                rush += r
                post += q
                out[cls + "_wu_per_coin"] = rounded(Fraction(r + q, N_CLASS[cls]), 3)
            out["passed"] = True
            out["lifetime_wu_per_coin"] = rounded(Fraction(rush + post, N_TOTAL), 3)
            out["rush_blocks"] = rounded(Fraction(rush, BLOCK_WU), 6)
            out["rush_block_days"] = rounded(Fraction(rush, DAY_WU), 3)
            out["rush_wu_per_coin"] = rounded(Fraction(rush, N_TOTAL), 3)
            out["spend_wu_per_coin"] = rounded(Fraction(post, N_TOTAL), 3)
            out["lifetime_block_days"] = rounded(Fraction(rush + post, DAY_WU), 3)
            out["owners_acting_before_sunset"] = rounded(Fraction(acting, N_TOTAL), 3)
            out["message"] = "no attack found in the model; owner's run accepted"
        else:
            out["message"] = " | ".join(notes)[:500]
    except SpecError as e:
        out["message"] = ("spec error: %s" % e)[:500]
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
        out["message"] = ("malformed input: %s" % type(e).__name__)[:500]
    except RecursionError:
        out["message"] = "spec error: term nesting too deep"
    return out


if __name__ == "__main__":
    print(json.dumps(evaluate(json.load(sys.stdin)), ensure_ascii=True))
