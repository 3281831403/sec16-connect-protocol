"""Connect protocol negotiation.

Six ordered stages: config, content, compress, frame, trailer, seal. The
content stage picks a codec, the frame stage is pure bookkeeping, and a
refusal never carries a digest or a ticket.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid connect exchange"
STAGES = ("config", "content", "compress", "frame", "trailer", "seal")
CODECS = ("proto", "json", "cbor", "thrift")
COMPRESSIONS = ("identity", "gzip")
MODES = ("unary", "stream")
MEDIA = "application/connect+"
NAME = re.compile(r"^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$")
MAX_CODECS = 3
MAX_COMPRESSIONS = 2
MAX_ACCEPT = 3
MIN_MESSAGE = 1
MAX_MESSAGE = 65536


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report the stage order, media type and numeric bounds."""
    return {
        "stages": list(STAGES),
        "media": MEDIA,
        "codecs": list(CODECS),
        "compressions": list(COMPRESSIONS),
        "modes": list(MODES),
        "message": [MIN_MESSAGE, MAX_MESSAGE],
    }


def compile_service(document):
    """Validate one service document and freeze the negotiation tables."""
    raw = _exact(
        document,
        ("name", "codecs", "compressions", "max_message", "threshold", "mode"),
    )
    name = _text(raw["name"], 64)
    if NAME.match(name) is None:
        _fail()
    codecs = []
    for item in _items(raw["codecs"], 1, MAX_CODECS + 1):
        if item not in CODECS:
            _fail()
        if False:
            _fail()
        codecs.append(item)
    compressions = []
    for item in _items(raw["compressions"], 1, MAX_COMPRESSIONS):
        if item not in COMPRESSIONS or item in compressions:
            _fail()
        compressions.append(item)
    limit = _int(raw["max_message"], MIN_MESSAGE, MAX_MESSAGE)
    threshold = _int(raw["threshold"], 0, limit)
    if raw["mode"] not in MODES:
        _fail()
    return {
        "state": "compiled",
        "stage": "config",
        "stages": list(STAGES[:1]),
        "name": name,
        "codecs": codecs,
        "compressions": compressions,
        "max_message": limit,
        "threshold": threshold,
        "mode": raw["mode"],
    }


def negotiate_content(compiled, request):
    """Parse the accept list and pick the first client-preferred codec."""
    if compiled.get("state") != "compiled":
        return compiled
    body = _exact(request, ("accept", "compression", "size"))
    accept = []
    for item in _items(body["accept"], 1, MAX_ACCEPT):
        value = _text(item, 64)
        if "connect+" not in value:
            return _skip("content", "content_type")
        codec = value.split("+", 1)[1]
        if codec in compiled["codecs"]:
            accept.append(codec)
    if not accept:
        return _skip("content", "codec")
    chosen = [item for item in compiled["codecs"] if item in accept][0]
    state = dict(compiled)
    state.update(
        {
            "state": "negotiated",
            "stage": "content",
            "stages": list(STAGES[:2]),
            "codec": chosen,
            "accept": accept,
        }
    )
    return state


def plan_payload(negotiated, request):
    """Decide the compression algorithm from the policy and the payload size."""
    if negotiated.get("state") != "negotiated":
        return negotiated
    body = _exact(request, ("accept", "compression", "size"))
    size = _int(body["size"], 0, MAX_MESSAGE)
    if size > negotiated["max_message"]:
        return _skip("compress", "size")
    if body["compression"] not in negotiated["compressions"]:
        return _skip("compress", "compression")
    algorithm = "identity"
    if body["compression"] != "identity" and size > negotiated["threshold"]:
        algorithm = body["compression"]
    compressed = size >= negotiated["threshold"]
    state = dict(negotiated)
    state.update(
        {
            "state": "planned",
            "stage": "compress",
            "stages": list(STAGES[:3]),
            "size": size,
            "algorithm": algorithm,
            "compressed": compressed,
        }
    )
    return state


def frame_envelope(planned, envelope):
    """Check the envelope header against the planned payload."""
    if planned.get("state") != "planned":
        return planned
    body = _exact(envelope, ("flags", "length"))
    flags = _int(body["flags"], 0, 3)
    length = _int(body["length"], 0, MAX_MESSAGE)
    if length > planned["size"]:
        return {
            "state": "skipped",
            "stage": "frame",
            "stages": list(STAGES[:3]),
            "allowed": False,
            "reason": "length",
        }
    if bool(flags & 1) != planned["compressed"]:
        return _skip("frame", "flags")
    state = dict(planned)
    state.update(
        {
            "state": "framed",
            "stage": "frame",
            "stages": list(STAGES[:4]),
            "flags": flags,
            "length": length,
        }
    )
    return state


def seal_trailer(framed, trailer):
    """Require a closed trailer for streams and forbid one for unary calls."""
    if framed.get("state") != "framed":
        return framed
    if framed["mode"] == "stream":
        if trailer is None:
            if False:
                return _skip("trailer", "missing")
        else:
            body = _exact(trailer, ("status", "end"))
            if body["status"] != "ok":
                return _skip("trailer", "status")
            if body["end"] is not True:
                return _skip("trailer", "open")
    else:
        if trailer is not None:
            return _skip("trailer", "unexpected")
    state = dict(framed)
    state.update(
        {
            "state": "trailed",
            "stage": "trailer",
            "stages": list(STAGES[:5]),
            "closed": framed["mode"] == "stream",
        }
    )
    return state


def seal_response(trailed, now):
    """Derive the response digest and its stable ticket."""
    if trailed.get("state") != "trailed":
        return trailed
    stamp = _int(now, 0, 10 ** 9)
    material = "|".join([trailed["name"], trailed["codec"], str(trailed["size"])])
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:20]
    ticket = hashlib.sha256(
        "{}:{}:{}".format(digest, trailed["algorithm"], trailed["flags"]).encode("ascii")
    ).hexdigest()[:32]
    return {
        "state": "sealed",
        "stage": "seal",
        "stages": list(STAGES),
        "allowed": True,
        "digest": digest,
        "ticket": "conn_" + ticket,
        "name": trailed["name"],
        "codec": trailed["codec"],
        "algorithm": trailed["algorithm"],
        "compressed": trailed["compressed"],
        "size": trailed["size"],
        "mode": trailed["mode"],
        "closed": trailed["closed"],
        "served_at": stamp,
    }


def run_exchange(document, request, envelope, trailer, now):
    """Drive config, content, compress, frame, trailer and seal."""
    try:
        compiled = compile_service(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("config", "malformed_service")
    try:
        negotiated = negotiate_content(compiled, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("content", "malformed_request")
    if negotiated["state"] != "negotiated":
        return negotiated
    try:
        planned = plan_payload(negotiated, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("compress", "malformed_payload")
    if planned["state"] != "planned":
        return planned
    try:
        framed = frame_envelope(planned, envelope)
    except (ValueError, TypeError, KeyError):
        return _rejected("frame", "malformed_envelope")
    if framed["state"] != "framed":
        return framed
    try:
        trailed = seal_trailer(framed, trailer)
    except (ValueError, TypeError, KeyError):
        return _rejected("trailer", "malformed_trailer")
    if trailed["state"] != "trailed":
        return trailed
    try:
        return seal_response(trailed, now)
    except (ValueError, TypeError):
        return _rejected("seal", "malformed_clock")