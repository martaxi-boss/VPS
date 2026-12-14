"""Optional, framework-neutral public-language routing policy.

Country is a trusted server-side ISO alpha-2 result, never a request header
supplied by the visitor. No lookup, redirect, tracking or persistence here.
The consumer retains its own route, content and SEO policies.
"""
from __future__ import annotations

import re

LANGUAGE = re.compile(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*")
COUNTRY = re.compile(r"[A-Z]{2}")
KEYS = frozenset({
    "enabled", "default_language", "fallback_language", "country_languages",
    "locale_prefixes", "public_paths", "public_prefixes",
    "excluded_prefixes", "localized_home_paths",
})
REQUIRED = KEYS - {"excluded_prefixes", "localized_home_paths"}


def safe_path(value):
    """Only normalized internal paths; never interpret encoded separators."""
    return (isinstance(value, str) and 1 <= len(value) <= 2048
            and value.startswith("/") and "//" not in value
            and not any(c in value for c in ("?", "#", "%", "\\"))
            and not any(ord(c) < 33 or ord(c) == 127 for c in value)
            and not any(p in (".", "..") for p in value.split("/")))


def valid_prefix(value):
    return safe_path(value) and value != "/" and value.endswith("/")


def _list(values, predicate, limit):
    if (not isinstance(values, list) or len(values) > limit
            or not all(predicate(v) for v in values)
            or len(set(values)) != len(values)):
        raise ValueError("Invalid language route list")


def _language(value):
    return isinstance(value, str) and len(value) <= 40 and bool(LANGUAGE.fullmatch(value))


def validate_language_routing(policy):
    """Validate opt-in configuration; reject ambiguity and unsupported locales."""
    if (not isinstance(policy, dict) or not REQUIRED <= set(policy) <= KEYS
            or type(policy["enabled"]) is not bool):
        raise ValueError("Invalid language routing policy")
    prefixes = policy["locale_prefixes"]
    countries = policy["country_languages"]
    if (not isinstance(prefixes, dict) or not 1 <= len(prefixes) <= 40
            or not all(valid_prefix(p) and _language(lang) for p, lang in prefixes.items())):
        raise ValueError("Invalid language prefixes")
    if any(a != b and b.startswith(a) for a in prefixes for b in prefixes):
        raise ValueError("Overlapping locale prefixes")
    languages = set(prefixes.values())
    if len({lang.lower() for lang in languages}) != len(languages):
        raise ValueError("Inconsistent language tags")
    if any(not _language(policy[k]) or policy[k] not in languages
           for k in ("default_language", "fallback_language")):
        raise ValueError("Default/fallback language unavailable")
    if (not isinstance(countries, dict) or len(countries) > 249
            or not all(isinstance(code, str) and COUNTRY.fullmatch(code)
                       and _language(lang) and lang in languages
                       for code, lang in countries.items())):
        raise ValueError("Invalid country-language mapping")
    paths, public = policy["public_paths"], policy["public_prefixes"]
    excluded = policy.get("excluded_prefixes", [])
    _list(paths, safe_path, 200)
    _list(public, valid_prefix, 80)
    _list(excluded, valid_prefix, 80)
    if not paths and not public:
        raise ValueError("No explicitly public language routes")
    if any(any(p.startswith(prefix) for prefix in prefixes) for p in paths + public):
        raise ValueError("Public base routes must not contain locale prefixes")
    homes = policy.get("localized_home_paths", {})
    if (not isinstance(homes, dict) or not set(homes) <= set(prefixes)
            or any(not safe_path(path) or not path.startswith(prefix)
                   for prefix, path in homes.items())
            or (homes and "/" not in paths)):
        raise ValueError("Invalid localized home routes")
    for prefix, path in homes.items():
        rest = "/" + path[len(prefix):]
        if rest != "/" and _public(policy, rest):
            raise ValueError("Localized home collides with public base route")
        if _excluded(policy, path):
            raise ValueError("Localized home route excluded")
    return policy


def _excluded(policy, path):
    return any(path == p.rstrip("/") or path.startswith(p)
               for p in policy.get("excluded_prefixes", []))


def _public(policy, path):
    return not _excluded(policy, path) and (
        path in policy["public_paths"]
        or any(path.startswith(p) for p in policy["public_prefixes"])
    )


def resolve_language(policy, path, country=None):
    """Resolve language and cache contract without mutating a URL or request.

    Explicit language wins even if geo mode is disabled. Outside the allowed
    public routes, return unmanaged so the application retains its own rules.
    An unknown country follows the configured fallback; no browser/cookie
    overrides. The caller must enforce trusted proxy inputs before calling.
    """
    validate_language_routing(policy)
    unmanaged = {"language": None, "source": "unmanaged", "prefix": None,
                 "base_path": None, "cache_control": None}
    if not safe_path(path) or _excluded(policy, path):
        return unmanaged
    for prefix, language in policy["locale_prefixes"].items():
        if path.startswith(prefix):
            root = "/" if path == policy.get("localized_home_paths", {}).get(prefix) else "/" + path[len(prefix):]
            if not _public(policy, root):
                return unmanaged
            return {"language": language, "source": "explicit", "prefix": prefix,
                    "base_path": root, "cache_control": "private, no-store" if policy["enabled"] else None}
    if not _public(policy, path):
        return unmanaged
    if not policy["enabled"]:
        return {"language": policy["default_language"], "source": "default",
                "prefix": None, "base_path": path, "cache_control": None}
    country = country if isinstance(country, str) and COUNTRY.fullmatch(country) else None
    language = policy["country_languages"].get(country, policy["fallback_language"])
    return {"language": language, "source": "geo", "prefix": None,
            "base_path": path, "cache_control": "private, no-store"}


def localized_path(policy, prefix, path):
    """Construct a local explicit route, or preserve an excluded/non-public path.

    Input is a normalized internal path, without query/fragment. The caller
    may preserve its existing query separately; external URLs are never rewritten.
    """
    validate_language_routing(policy)
    if (not isinstance(prefix, str) or prefix not in policy["locale_prefixes"]
            or not safe_path(path) or not _public(policy, path)):
        return path
    result = (policy.get("localized_home_paths", {}).get(prefix, prefix)
              if path == "/" else prefix + path.lstrip("/"))
    return path if _excluded(policy, result) else result
