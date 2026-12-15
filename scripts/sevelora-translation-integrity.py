"""Pure integrity checks from Sexshop 27a6ffd945b94a8d9887aeed3506c255b4aeb4dd; no inference. Structural checks are not editorial approval."""
import hashlib
import json
import re
from collections import Counter

def source_hash(product):
    raw = json.dumps([product["name"], product["description"], product["brand"]],
                     ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

NUMBER_LITERAL = re.compile(r"\d+(?:[.,]\d+)*")
NUMBER_SEQUENCE_LITERAL = re.compile(r"\d{1,3}(?:[ \u00a0\u202f]\d{3})+|\d+(?:[.,]\d+)*")
REFERENCE_LITERAL = re.compile(
    r"(?<!\w)[A-Za-zÀ-ÿ][A-Za-zÀ-ÿ0-9]*\+|"
    r"(?<!\w)[A-Za-zÀ-ÿ]+[A-Za-zÀ-ÿ0-9]*\d[A-Za-zÀ-ÿ0-9+]*"
)
NUMBER_MARKER = re.compile(r"\[\s*\[\s*(QZ[A-Z]{2})\s*\]\s*\]", re.I)


def number_sequence(value):
    # The source catalogue uses Portuguese notation: 1.000 and the French
    # grouping 1 000 have the same value. A comma in 1,000 can be a decimal
    # mark; never conflate it with either thousands notation. Keep mixed
    # grouping/decimal forms conservative until they can be parsed exactly.
    def canonical(x):
        if re.fullmatch(r"\d{1,3}(?:\.\d{3})+", x):
            return x.replace(".", "")
        if re.fullmatch(r"\d{1,3}(?:[ \u00a0\u202f]\d{3})+", x):
            return re.sub(r"[ \u00a0\u202f]", "", x)
        if re.fullmatch(r"\d{1,3},\d{3}", x):
            return x
        return x.replace(",", ".")
    return tuple(canonical(m.group()) for m in NUMBER_SEQUENCE_LITERAL.finditer(value))


def numbers(value):
    return Counter(number_sequence(value))


def reference_sequence(value):
    """Keep source model codes and marked names, including their accents."""
    return tuple(m.group() for m in REFERENCE_LITERAL.finditer(value))

def brand_pattern(brand, mode):
    if mode not in ("raw", "term"):
        raise ValueError("invalid_brand_matching_mode")
    literal = re.escape(brand)
    return r"(?<!\w)" + literal + r"(?!\w)" if mode == "term" else literal


def brand_count(text, brand, mode="raw"):
    if not brand:
        return 0
    return len(re.findall(brand_pattern(brand.casefold(), mode), text.casefold()))


def trademark_sequence(text, brand):
    """Keep registered/trademark symbols attached to their source brand."""
    if not brand:
        return ((), tuple(c for c in text if c in ("™", "®")))
    return (tuple(text[m.end():m.end()+1] for m in brand_spans(text, brand)
                  if text[m.end():m.end()+1] in ("™", "®")),
            tuple(c for c in text if c in ("™", "®")))


def brand_mode(source, brand):
    """Diagnostic classification only; production validation uses raw matching.

    Run 49209280376 disproved complete-term matching as a general improvement.
    Keep this helper only to classify aggregate diagnostic evidence.
    """
    return ("term" if brand_count(source, brand, "raw") == brand_count(source, brand, "term")
            else "raw")


def brand_spans(source, brand, mode="raw"):
    if not brand:
        return []
    matches = [m for m in re.finditer(brand_pattern(brand, mode), source, re.I)
               if m.group().casefold() == brand.casefold()]
    if len(matches) != brand_count(source, brand, mode):
        raise ValueError("ambiguous_brand_span")
    return matches


def brand_occurrences_preserved(source, candidate, brand, mode="raw"):
    """Keep the original literal count AND never lose a complete source term.

    Raw matching remains conservative for embedded product identifiers.
    A raw count alone can falsely approve a standalone brand X that has
    vanished into a word such as 'example'. Do not switch to term-only
    matching globally: the prior real-data comparison rejected that policy.
    """
    count = brand_count(source, brand, mode)
    if not count:
        return True
    if brand_count(candidate, brand, mode) != count:
        return False
    return (mode != "raw" or
            brand_count(candidate, brand, "term") >= brand_count(source, brand, "term"))


def preserve_brand_spelling(source, candidate, brand, mode="raw"):
    """Match literal occurrences, never invent a missing brand or append one."""
    if not isinstance(candidate, str) or not candidate.strip():
        return None
    count = brand_count(source, brand, mode)
    if not count:
        return candidate
    if not brand_occurrences_preserved(source, candidate, brand, mode):
        return None
    try:
        originals = brand_spans(source, brand, mode)
        matches = brand_spans(candidate, brand, mode)
    except ValueError:
        return None
    pieces, end = [], 0
    for original, match in zip(originals, matches):
        pieces.extend((candidate[end:match.start()], original.group()))
        end = match.end()
    pieces.append(candidate[end:])
    return "".join(pieces)

def safe_translation(source, translated, brand, limit, *, matching_mode=None):
    if not isinstance(translated, str):
        return False
    if not translated.strip() or len(translated) > limit or re.search(r"[\x00-\x1f\x7f<>]", translated):
        return False
    if numbers(source) != numbers(translated):
        return False
    if reference_sequence(source) != reference_sequence(translated):
        return False
    try:
        if trademark_sequence(source, brand) != trademark_sequence(translated, brand):
            return False
    except ValueError:
        return False
    mode = "raw" if matching_mode is None else matching_mode
    if not brand_occurrences_preserved(source, translated, brand, mode):
        return False
    return True

def valid_pair(product, pair, *, matching_mode=None):
    if not isinstance(pair, dict):
        return False
    return (safe_translation(product["name"], pair.get("name"), product["brand"], 500, matching_mode=matching_mode)
            and safe_translation(product["description"], pair.get("description"), product["brand"], 12000, matching_mode=matching_mode)
            and pair["description"].strip().casefold() != product["description"].strip().casefold())

