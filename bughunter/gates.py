"""Refusals and the checks shared by every write path.

A refusal is an exception carrying an exit code, not a paragraph of advice. The
CLI turns it into exit 3 (REFUSED), and an agent that rewords the same claim gets
the same answer.
"""

from __future__ import annotations

import re

from . import const
from .redact import find_secrets


_STOP = frozenset(
    "a an and the of on in to for with via at by from is are be test tests testing check checks probe try "
    "whether if that this it its as or does do into against using use".split()
)


class HuntError(Exception):
    code = const.EXIT_USAGE
    label = "ERROR"


class Usage(HuntError):
    code = const.EXIT_USAGE
    label = "USAGE"


class LocalError(HuntError):
    code = const.EXIT_USAGE
    label = "LOCAL ERROR"


class Refused(HuntError):
    code = const.EXIT_REFUSED
    label = "REFUSED"


class NotFound(HuntError):
    code = const.EXIT_NOT_FOUND
    label = "NOT FOUND"


class Halted(HuntError):
    code = const.EXIT_HALTED
    label = "HALTED"


class Backoff(HuntError):
    code = const.EXIT_BACKOFF
    label = "BACKOFF"


def scope_ready(store) -> None:
    """Refuse to record work until an authorization basis, goals and rules exist.

    Authorization is the one part of this that must not be advice. Work recorded
    before a scope exists cannot be counted, so the chokepoints refuse it.
    """
    auth = store.meta("authorization") or {}
    if not (auth.get("program_url") or auth.get("statement")):
        raise Refused(
            "no authorization basis recorded. An engagement starts from an official program page "
            "(`init <name> --program <url>`) or the operator's written scope (`--authorization`); a "
            "domain name alone is never authorization."
        )
    if not store.val("SELECT COUNT(*) FROM goals", default=0):
        raise Refused(
            "no goals recorded. Decompose the brief into final, verifiable results first "
            "(`goal add`); without one there is nothing to work toward and nothing that can finish."
        )
    if not store.val("SELECT COUNT(*) FROM constraints WHERE kind IN ('allow','deny')", default=0):
        raise Refused(
            "no constraints recorded. Write down what the operator said may and may not be done "
            "(`constraint add --kind allow|deny`), with the concrete hosts named. Scope that is "
            "not written down does not exist."
        )


def no_secrets(*texts: str, field: str = "record") -> None:
    for text in texts:
        hits = find_secrets(text or "")
        if hits:
            names = ", ".join(sorted({h[0] for h in hits}))
            raise Refused(
                f"the {field} contains what looks like a secret ({names}). Secrets never go into "
                "a record, a report or a message: replace the value with <redacted> and keep only "
                "what the analysis needs (name, length, attributes)."
            )


_WORD = re.compile(r"[a-z0-9]+")
_URL_HOST = re.compile(r"\bhttps?://[^/\s'\"<>]+", re.I)
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?\b|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", re.I)


def norm_text(text: str) -> str:
    """Content words of a direction, for duplicate detection.

    Hosts and URL prefixes are dropped (every intent on one target shares them, so
    they would make unrelated directions look alike), as are stopwords and one-letter
    fragments.
    """
    t = _URL_HOST.sub(" ", (text or "").lower())
    t = _DOMAIN.sub(" ", t)
    return " ".join(w for w in _WORD.findall(t) if len(w) > 1 and w not in _STOP)


def jaccard(a: str, b: str) -> float:
    sa, sb = set(a.split()), set(b.split())
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


SIMILAR = 0.8


def direction_key(text: str) -> str:
    """A coarse fingerprint for stagnation detection: content words, sorted."""
    words = [w for w in norm_text(text).split() if not w.isdigit()]
    return " ".join(sorted(set(words))[:14])


DEICTIC = ("current target", "current host", "current port", "this site", "this one", "the target")
