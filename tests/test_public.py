"""Public acceptance tests for Connect protocol negotiation."""

from __future__ import annotations

import pytest

from connectrpc import (
    STAGES,
    compile_service,
    frame_envelope,
    negotiate_content,
    plan_payload,
    profile,
    run_exchange,
    seal_response,
    seal_trailer,
)

SVC = "svc.api"


def doc(**over):
    raw = {
        "name": SVC,
        "codecs": ["proto", "json"],
        "compressions": ["identity", "gzip"],
        "max_message": 1024,
        "threshold": 64,
        "mode": "stream",
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {"accept": ["application/connect+proto"], "compression": "gzip", "size": 128}
    raw.update(over)
    return raw


def env(**over):
    raw = {"flags": 1, "length": 128}
    raw.update(over)
    return raw


def sealed_trailer(**over):
    raw = {"status": "ok", "end": True}
    raw.update(over)
    return raw


def compiled(**over):
    return compile_service(doc(**over))


def negotiated(**over):
    return negotiate_content(compiled(), req(**over))


def planned(**over):
    return plan_payload(negotiated(), req(**over))


def framed(**over):
    return frame_envelope(planned(), env(**over))


def trailed(**over):
    return seal_trailer(framed(), sealed_trailer())


def test_service_table_and_codec_bounds():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["media"] == "application/connect+"
    assert front["message"] == [1, 65536]
    assert compile_service(doc())["state"] == "compiled"

    with pytest.raises(ValueError):
        compile_service(doc(codecs=["proto", "json", "cbor", "thrift"]))
    with pytest.raises(ValueError):
        compile_service(doc(codecs=["proto", "proto"]))


def test_media_type_must_be_the_connect_form():
    state = negotiate_content(compiled(), req(accept=["text/connect+proto"]))
    assert state["state"] == "skipped" and state["reason"] == "content_type"
    assert state["stages"] == list(STAGES[:2])

    ok = negotiate_content(compiled(), req(accept=["application/connect+json"]))
    assert ok["state"] == "negotiated" and ok["codec"] == "json"


def test_codec_choice_follows_the_client_order():
    client = ["application/connect+json", "application/connect+proto"]
    state = negotiate_content(compiled(), req(accept=client))
    assert state["codec"] == "json" and state["accept"] == ["json", "proto"]

    reverse = negotiate_content(compiled(), req(accept=list(reversed(client))))
    assert reverse["codec"] == "proto"


def test_compression_threshold_and_flag():
    edge = plan_payload(negotiated(size=64), req(size=64))
    assert edge["algorithm"] == "gzip" and edge["compressed"] is True

    below = plan_payload(negotiated(size=63), req(size=63))
    assert below["algorithm"] == "identity" and below["compressed"] is False

    plain = plan_payload(negotiated(), req(compression="identity", size=128))
    assert plain["algorithm"] == "identity" and plain["compressed"] is False


def test_envelope_length_and_stage_marker():
    state = frame_envelope(planned(), env(length=4))
    assert state["state"] == "skipped" and state["reason"] == "length"
    assert state["stages"] == list(STAGES[:4])

    exact = frame_envelope(planned(), env(length=128))
    assert exact["state"] == "framed" and exact["length"] == 128

    whole = run_exchange(doc(), req(), env(), sealed_trailer(), 900)
    assert whole["state"] == "sealed" and whole["stages"] == list(STAGES)
    assert whole["ticket"].startswith("conn_") and len(whole["digest"]) == 20
    assert seal_response(trailed(), 900) == whole