import itertools
import json
import os
import sys
import threading
import time

import pytest
import requests
from flask import Flask
from werkzeug.serving import make_server

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import client as client_mod
import keyserver as ks_mod

CONTROL_TOKEN = "integracios-teszt-token"
_PORT_BASE = itertools.count(15910, 10)


def _run_app(app, port):
    server = make_server("127.0.0.1", port, app, threaded=True)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _make_client_app(cc):
    app = Flask(f"client_{cc.client_id}_{id(cc)}")
    app.add_url_rule("/inbox", endpoint="inbox", view_func=cc.process_inbox, methods=["POST"])
    app.add_url_rule(
        "/control/configure",
        endpoint="control_configure",
        view_func=cc.control_configure,
        methods=["POST"],
    )
    app.add_url_rule(
        "/control/start",
        endpoint="control_start",
        view_func=cc.control_start,
        methods=["POST"],
    )
    app.add_url_rule("/log", endpoint="log", view_func=cc.get_logs, methods=["GET"])
    return app


@pytest.fixture()
def running_system():
    base = next(_PORT_BASE)
    ks_port, a_port, b_port = base + 1, base + 2, base + 3
    ks_url = f"http://127.0.0.1:{ks_port}"
    a_url = f"http://127.0.0.1:{a_port}"
    b_url = f"http://127.0.0.1:{b_port}"

    algs = [{"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF"}]

    ks_server = _run_app(ks_mod.app, ks_port)

    cc_a = client_mod.ClientClass(
        client_id="azim1234-1",
        client_url=a_url,
        keyserver_url=ks_url,
        control_token=CONTROL_TOKEN,
        algorithms=algs,
    )
    cc_a.generate_rsa_keypair()
    a_server = _run_app(_make_client_app(cc_a), a_port)
    cc_a.register_to_keyserver()

    cc_b = client_mod.ClientClass(
        client_id="azim1234-2",
        client_url=b_url,
        keyserver_url=ks_url,
        control_token=CONTROL_TOKEN,
        algorithms=algs,
    )
    cc_b.generate_rsa_keypair()
    b_server = _run_app(_make_client_app(cc_b), b_port)
    cc_b.register_to_keyserver()

    time.sleep(0.2)
    try:
        yield {
            "keyserver": ks_url,
            "a": a_url,
            "b": b_url,
            "token": CONTROL_TOKEN,
        }
    finally:
        a_server.shutdown()
        b_server.shutdown()
        ks_server.shutdown()


def test_full_conversation_with_transfer(running_system):
    sysinfo = running_system
    headers = {"X-Control-Token": sysinfo["token"]}

    resp = requests.post(
        f"{sysinfo['a']}/control/start",
        json={
            "peer": "azim1234-2",
            "transfer": {"amount": "100", "token": "3f9a1c0b7d2e4a65"},
        },
        headers=headers,
        timeout=10,
    )
    assert resp.status_code == 200

    time.sleep(2.0)

    a_logs = requests.get(f"{sysinfo['a']}/log", headers=headers, timeout=10).text
    b_logs = requests.get(f"{sysinfo['b']}/log", headers=headers, timeout=10).text

    assert "UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65" in b_logs
    assert "event=send_envelope type=bye" in a_logs
    assert "event=shared_key_derived" in a_logs
    assert "event=shared_key_derived" in b_logs


def test_two_consecutive_conversations_do_not_interfere(running_system):
    sysinfo = running_system
    headers = {"X-Control-Token": sysinfo["token"]}

    for amount in ("100", "200"):
        resp = requests.post(
            f"{sysinfo['a']}/control/start",
            json={
                "peer": "azim1234-2",
                "transfer": {"amount": amount, "token": "3f9a1c0b7d2e4a65"},
            },
            headers=headers,
            timeout=10,
        )
        assert resp.status_code == 200
        time.sleep(2.0)

    b_logs = requests.get(f"{sysinfo['b']}/log", headers=headers, timeout=10).text
    assert "UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65" in b_logs
    assert "UTALAS osszeg=000000200 token=3f9a1c0b7d2e4a65" in b_logs

    a_logs = requests.get(f"{sysinfo['a']}/log", headers=headers, timeout=10).text
    assert a_logs.count("event=send_envelope type=bye") == 2