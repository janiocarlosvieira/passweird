# ADR-0014 §2.1 - optional context per container (ctx).
#
# Same three kinds of evidence as test_v3_derive.py:
#   1. golden vectors      - ctx.json, what this implementation does;
#   2. independent checks  - the Argon2id of the ctx against a second library;
#   3. properties          - v3 unchanged without a ctx, every site output
#                            changed and no local one with it, the order of
#                            keyfile and ctx, wiping, the equality check.
import hashlib

import pytest

from passweird.v3 import canon, derive
from v3_support import load

VECTORS = load("ctx.json")
DERIVATION = load("derivation.json")
FIXED_K0 = bytes.fromhex(VECTORS["fixed_k0_hex"])
FIXED_KEYFILE = bytes.fromhex(VECTORS["fixed_keyfile_hex"])
FIXED_X = bytes.fromhex(VECTORS["fixed_x_hex"])
LOCAL_PURPOSES = {"fingerprint", "journal-recovery", "keyfile-wrap"}

MASTER, BOOST = "Minha Senha Mestra", "cavalo bateria grampo correto girassol"


def _prk(name):
    if name == "keyfile":
        return derive.extract(FIXED_K0, derive.FACTOR_KEYFILE, FIXED_KEYFILE)
    return derive.extract(FIXED_K0)


def _session(keyfile=False):
    session = derive.Session(bytearray(FIXED_K0), "u")
    if keyfile:
        session.use_keyfile(FIXED_KEYFILE)
    return session


def _okm_kwargs(case):
    return dict(site=case["site"], login=case["login"], counter=case["counter"],
                extra=bytes.fromhex(case["extra_hex"]))


# --- 1. golden vectors -------------------------------------------------------

def test_vectors_use_the_fixed_inputs_of_derivation_json():
    assert VECTORS["alg"] == derive.ALG == DERIVATION["alg"]
    assert VECTORS["fixed_k0_hex"] == DERIVATION["fixed_k0_hex"]
    assert VECTORS["fixed_keyfile_hex"] == DERIVATION["fixed_keyfile_hex"]
    assert VECTORS["argon2"] == DERIVATION["argon2"]


@pytest.mark.parametrize("case", VECTORS["typed_form"], ids=lambda c: c.get("note") or repr(c.get("input")))
def test_typed_form_vectors(case):
    value = case["input_repeat"][0] * case["input_repeat"][1] if "input_repeat" in case else case["input"]
    if case.get("reject"):
        with pytest.raises(canon.CanonicalError, match="ctx"):
            canon.ctx(value)
    elif case.get("expected_same_as_input"):
        assert canon.ctx(value) == value
    else:
        assert canon.ctx(value) == case["expected"]


@pytest.mark.parametrize("case", VECTORS["check"], ids=lambda c: c["note"])
def test_check_vectors(case):
    if case.get("reject"):
        with pytest.raises(canon.CanonicalError, match="ctx"):
            canon.check_ctx(case["ctx"], case["master"], case["boost"])
    else:
        assert canon.check_ctx(case["ctx"], case["master"], case["boost"]) == case["expected"]


@pytest.fixture(scope="module")
def stretched_ctx():
    """The two full-cost Argon2id runs of the ctx, done once for the module."""
    out = {}
    for case in VECTORS["stretch"]:
        s_ctx = bytes.fromhex(case["s_ctx_hex"])
        out[case["label"]] = bytes(derive.stretch_ctx(case["ctx_canonical"], s_ctx))
    return out


@pytest.mark.parametrize("case", VECTORS["stretch"], ids=lambda c: c["label"])
def test_stretch_vectors(case, stretched_ctx):
    prk_sel = _prk(case["prk_sel"])
    assert bytes(prk_sel).hex() == case["prk_sel_hex"]
    assert canon.ctx(case["ctx_typed"]) == case["ctx_canonical"]
    assert derive.info("ctx-salt").hex() == case["ctx_salt_info_hex"]
    assert derive.ctx_salt(prk_sel).hex() == case["s_ctx_hex"]
    assert derive.stretch_ctx_input(case["ctx_canonical"]).hex() == case["argon2_password_hex"]
    x = stretched_ctx[case["label"]]
    assert x.hex() == case["x_hex"]
    assert derive.ctx_tag(x).hex() == case["c_hex"]
    prk_site = derive.extract_ctx(prk_sel, x)
    assert bytes(prk_site).hex() == case["prk_site_hex"]
    assert derive.fingerprint(prk_site) == case["ctx_fingerprint"]
    assert derive.password(prk_site, "github.com") == case["password_github"]


@pytest.mark.parametrize("case", VECTORS["stretch"], ids=lambda c: c["label"])
def test_session_reproduces_the_stretch_vectors(case):
    """The entry point a front end uses: keyfile first, then the typed ctx."""
    session = _session(keyfile=case["prk_sel"] == "keyfile")
    session.use_ctx(case["ctx_typed"], MASTER, BOOST)
    assert bytes(session.prk).hex() == case["prk_site_hex"]
    assert session.ctx_fingerprint == case["ctx_fingerprint"]
    assert session.password("https://www.GitHub.com/") == case["password_github"]


@pytest.mark.parametrize("case", VECTORS["from_fixed_x"], ids=lambda c: c["prk_sel"])
def test_from_fixed_x_vectors(case):
    assert derive.ctx_tag(FIXED_X).hex() == case["c_hex"]
    assert bytes(derive.extract_ctx(_prk(case["prk_sel"]), FIXED_X)).hex() == case["prk_site_hex"]


def _site_prk_from_fixed_x(name):
    return derive.extract_ctx(_prk(name), FIXED_X)


@pytest.mark.parametrize("prk_sel", ["none", "keyfile"])
def test_site_purpose_vectors(prk_sel):
    prk_site = _site_prk_from_fixed_x(prk_sel)
    cases = VECTORS["site_purposes"][prk_sel]
    assert {c["purpose"] for c in cases} >= {
        "password", "totp", "ssh-ed25519", "ssh-checkint", "tls-ed25519", "tls-serial",
        "tls-rsa-p", "tls-rsa-q", "pgp-ed25519", "pgp-ctime"}
    for case in cases:
        kwargs = _okm_kwargs(case)
        assert derive.info(case["purpose"], **kwargs).hex() == case["info_hex"]
        assert derive.okm(prk_site, case["purpose"], case["length"], **kwargs).hex() == case["expected_hex"]


@pytest.mark.parametrize("case", VECTORS["passwords"], ids=lambda c: c["label"])
def test_password_vectors(case):
    prk_site = _site_prk_from_fixed_x(case["prk_sel"])
    extra = derive.password_extra(case["length"], case["classes"])
    args = (case["site"], case["login"], case["counter"])
    assert derive.info("password", *args, extra).hex() == case["info_hex"]
    stream = derive.okm(prk_site, "password", derive.PASSWORD_STREAM_BYTES, *args, extra)
    assert stream[:64].hex() == case["stream_first_64_hex"]
    assert hashlib.sha256(stream).hexdigest() == case["stream_sha256"]
    assert derive.password(prk_site, *args, case["length"], case["classes"]) == case["expected_password"]


def test_local_purpose_vectors_are_those_of_derivation_json():
    in_derivation = {(c["purpose"], c["extra_hex"]): c["expected_hex"]
                     for c in DERIVATION["purposes"] if c["purpose"] in LOCAL_PURPOSES}
    for case in VECTORS["local_purposes"]["cases"]:
        assert derive.okm(_prk("none"), case["purpose"], case["length"], **_okm_kwargs(case)).hex() == \
            case["expected_hex"] == in_derivation[(case["purpose"], case["extra_hex"])]


def test_fingerprint_vectors():
    fps = VECTORS["fingerprints"]
    assert fps["root"] == derive.fingerprint(_prk("none")) == DERIVATION["fingerprint"]["expected"]
    assert fps["keyfile"] == derive.fingerprint(_prk("keyfile"))
    assert fps["ctx_without_keyfile"] == derive.fingerprint(_site_prk_from_fixed_x("none"))
    assert fps["ctx_with_keyfile"] == derive.fingerprint(_site_prk_from_fixed_x("keyfile"))
    assert len(set(fps.values())) == 4


# --- 2. independent check ----------------------------------------------------

@pytest.mark.parametrize("case", VECTORS["stretch"], ids=lambda c: c["label"])
def test_ctx_argon2id_cross_check_at_full_parameters(case, stretched_ctx):
    """argon2-cffi (libargon2) and cryptography (OpenSSL) must agree on X."""
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    except ImportError:
        pytest.skip("needs cryptography>=44 for an independent Argon2id (OpenSSL)")
    other = Argon2id(
        salt=bytes.fromhex(case["s_ctx_hex"]), length=derive.K0_BYTES,
        iterations=derive.ARGON2_TIME_COST, lanes=derive.ARGON2_PARALLELISM,
        memory_cost=derive.ARGON2_MEMORY_KIB,
    ).derive(bytes.fromhex(case["argon2_password_hex"]))
    assert other == stretched_ctx[case["label"]]
    assert other.hex() == case["x_hex"]


# --- 3. properties -----------------------------------------------------------

def _derivation_prk_name(case):
    return "keyfile" if case.get("label") == "keyfile-factor" else case.get("prk", "none")


def test_without_ctx_every_derivation_case_repeats_through_the_new_entry_points():
    """site_prk(·, None) and a Session with no ctx reproduce derivation.json."""
    sessions = {"none": _session(), "keyfile": _session(keyfile=True)}
    for name, session in sessions.items():
        assert bytes(derive.site_prk(_prk(name))) == bytes(_prk(name)) == bytes(session.prk)
        assert session.ctx_fingerprint is None
    for case in DERIVATION["purposes"]:
        session = sessions[case["prk"]]
        local = case["purpose"] in LOCAL_PURPOSES
        out = session.okm(case["purpose"], case["length"], local=local, **_okm_kwargs(case))
        assert out.hex() == case["expected_hex"]
        assert derive.okm(derive.site_prk(_prk(case["prk"])), case["purpose"], case["length"],
                          **_okm_kwargs(case)).hex() == case["expected_hex"]
    for case in DERIVATION["passwords"]:
        session = sessions[_derivation_prk_name(case)]
        assert session.password(case["site"], case["login"], case["counter"], case["length"],
                                case["classes"]) == case["expected_password"]
    for case in DERIVATION["totp"]:
        assert sessions[case["prk"]].totp_secret(case["site"], case["login"], case["counter"]) == \
            case["expected_base32"]
    assert sessions["none"].fingerprint == DERIVATION["fingerprint"]["expected"]
    assert sessions["keyfile"].fingerprint == DERIVATION["fingerprint"]["expected"]


@pytest.mark.parametrize("keyfile", [False, True], ids=["ctx", "keyfile-and-ctx"])
def test_with_ctx_every_site_output_changes_and_no_local_one(keyfile):
    plain, with_ctx = _session(keyfile), _session(keyfile)
    with_ctx.use_ctx("lanterna veludo cofre girassol", MASTER, BOOST)
    for case in DERIVATION["purposes"]:
        kwargs = _okm_kwargs(case)
        if case["purpose"] in LOCAL_PURPOSES:
            assert with_ctx.okm(case["purpose"], case["length"], local=True, **kwargs) == \
                plain.okm(case["purpose"], case["length"], local=True, **kwargs)
        else:
            assert with_ctx.okm(case["purpose"], case["length"], **kwargs) != \
                plain.okm(case["purpose"], case["length"], **kwargs)
    for case in DERIVATION["passwords"]:
        args = (case["site"], case["login"], case["counter"], case["length"], case["classes"])
        assert with_ctx.password(*args) != plain.password(*args)
    for case in DERIVATION["totp"]:
        args = (case["site"], case["login"], case["counter"])
        assert with_ctx.totp_secret(*args) != plain.totp_secret(*args)
    assert with_ctx.fingerprint == plain.fingerprint
    assert with_ctx.keyfile_fingerprint == plain.keyfile_fingerprint
    assert with_ctx.ctx_fingerprint not in (None, plain.fingerprint, plain.keyfile_fingerprint)


def test_keyfile_after_ctx_is_an_error_not_a_derivation():
    session = _session()
    session.use_ctx("lanterna veludo cofre girassol", MASTER, BOOST)
    prk_before = bytes(session.prk)
    with pytest.raises(derive.DerivationError, match="before the ctx"):
        session.use_keyfile(FIXED_KEYFILE)
    assert bytes(session.prk) == prk_before
    with pytest.raises(derive.DerivationError):
        session.use_ctx("outro cofre qualquer", MASTER, BOOST)


def test_keyfile_then_ctx_matches_the_vector_order():
    case = next(c for c in VECTORS["stretch"] if c["prk_sel"] == "keyfile")
    session = _session(keyfile=True)
    session.use_ctx(case["ctx_typed"], MASTER, BOOST)
    fps = session.fingerprints()
    assert fps == {"root": VECTORS["fingerprints"]["root"],
                   "keyfile": VECTORS["fingerprints"]["keyfile"],
                   "ctx": case["ctx_fingerprint"]}


def test_session_refuses_a_ctx_equal_to_the_master_or_boost_before_any_argon2id(monkeypatch):
    def no_argon2(*_):
        raise AssertionError("the check must run before the Argon2id of the ctx")
    monkeypatch.setattr(derive, "stretch_ctx", no_argon2)
    session = _session()
    for respelled in ("Cavalo Bateria Grampo Correto Girassol", "minha  senha mestrá"):
        with pytest.raises(canon.CanonicalError, match="ctx must differ"):
            session.use_ctx(respelled, MASTER, BOOST)
    with pytest.raises(canon.CanonicalError, match="ctx"):
        session.use_ctx("   ", MASTER, BOOST)
    assert session.ctx_fingerprint is None


def test_x_is_wiped_and_so_is_prk_site_on_close(monkeypatch):
    seen = []
    real = derive.stretch_ctx

    def capture(ctx, s_ctx):
        x = real(ctx, s_ctx)
        seen.append(x)
        return x
    monkeypatch.setattr(derive, "stretch_ctx", capture)
    session = _session(keyfile=True)
    session.use_ctx("lanterna veludo cofre girassol", MASTER, BOOST)
    [x] = seen
    assert len(x) == derive.K0_BYTES and not any(x)
    k0, prk_none, prk_keyfile, prk_site = session._k0, session.prk_none, session._prk_keyfile, session.prk
    assert any(prk_site)
    session.close()
    assert not any(k0) and not any(prk_none) and not any(prk_keyfile) and not any(prk_site)


def test_ctx_errors_name_the_field():
    for bad in ("", "  ", "a\u0007b", 42, "x" * 65536):
        with pytest.raises(canon.CanonicalError, match="ctx"):
            canon.ctx(bad)


def test_ctx_rule_is_the_boost_rule():
    for typed in ("  Lanterna  Veludo ", "ÁGUA pão", "a \u0301 b", "ørsted ß", "CAFÉ\u3000com\tLEITE"):
        assert canon.ctx(typed) == canon.boost(typed)


def test_check_requires_valid_master_and_boost():
    with pytest.raises(canon.CanonicalError, match="boost"):
        canon.check_ctx("lanterna", MASTER, "")
    with pytest.raises(canon.CanonicalError, match="master"):
        canon.check_ctx("lanterna", "", BOOST)


def test_low_level_rules():
    with pytest.raises(derive.DerivationError):
        derive.stretch_ctx("", bytes(32))
    with pytest.raises(derive.DerivationError):
        derive.ctx_tag(b"short")
    with pytest.raises(derive.DerivationError):
        derive.extract_ctx(b"short", FIXED_X)
