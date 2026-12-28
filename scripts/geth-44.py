# SPDX-License-Identifier: MIT
"""Mine a public ML-DSA-44 fixture with an isolated Geth v1.17.10 Osaka node."""

from argparse import ArgumentParser
from base64 import urlsafe_b64encode
from contextlib import closing, contextmanager
from hashlib import sha256
from hmac import digest
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
from urllib.error import URLError
from urllib.request import Request, urlopen

# Local chain and payload helpers adapted from pq-private-ledger (MIT).
GETH_PARAMS_SHA256 = "94657cdf80d2f0b136ff6d89003326f496d3b1ba1abcb1a855b7b98c941e9e28"
CAP = 16_777_216
POOL_LIMIT = 128 * 1024
ACTION_STATES = {"add": (1, 7), "sub": (2, 4), "batch8": (3, 20)}
ACTION_COUNTS = {f"{prefix}-{op}": 8 if op == "batch8" else 1
                 for prefix in ("abi", "packed", "standalone") for op in ACTION_STATES
                 if (prefix, op) != ("standalone", "batch8")}


def add_system_contracts(alloc, params):
    text = params.read_bytes()
    if sha256(text).hexdigest() != GETH_PARAMS_SHA256:
        raise ValueError("expected the unmodified Geth v1.17.10 protocol_params.go")
    for name in ("BeaconRoots", "HistoryStorage", "WithdrawalQueue", "ConsolidationQueue"):
        address, = re.findall(rf'{name}Address\s*= common.HexToAddress\("(0x[\da-fA-F]+)"\)', text.decode())
        code, = re.findall(rf'{name}Code\s*= common.FromHex\("([\da-fA-F]+)"\)', text.decode())
        account = alloc.setdefault(address.lower(), {"balance": "0x0", "nonce": "0x1"})
        if account.setdefault("code", "0x" + code) != "0x" + code:
            raise ValueError(f"unexpected system contract code at {address}")


class RpcError(RuntimeError):
    pass


def rpc(port, method, *params, token=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    with urlopen(Request(f"http://127.0.0.1:{port}", body, headers=headers), timeout=15) as response:
        message = json.load(response)
    if "error" in message:
        raise RpcError(f"{method}: {message['error']['message']}")
    return message["result"]


def engine_token(key):
    def base64(data):
        return urlsafe_b64encode(data).rstrip(b"=")

    payload = base64(b'{"alg":"HS256","typ":"JWT"}') + b"." + base64(json.dumps({"iat": int(time())}).encode())
    return (payload + b"." + base64(digest(key, payload, "sha256"))).decode()


def free_ports():
    with closing(socket.socket()) as rpc_socket, closing(socket.socket()) as engine_socket:
        for listener in (rpc_socket, engine_socket):
            listener.bind(("127.0.0.1", 0))
        return rpc_socket.getsockname()[1], engine_socket.getsockname()[1]


def genesis(snapshot):
    env = snapshot["env"]
    timestamp = int(env["currentTimestamp"], 16)
    forks = ("homesteadBlock", "eip150Block", "eip155Block", "eip158Block", "byzantiumBlock",
             "constantinopleBlock", "petersburgBlock", "istanbulBlock", "berlinBlock", "londonBlock",
             "mergeNetsplitBlock", "shanghaiTime", "cancunTime", "pragueTime", "osakaTime")
    config = dict.fromkeys(forks, 0)
    config.update(chainId=31337, terminalTotalDifficulty=0, blobSchedule={
        "cancun": {"target": 3, "max": 6, "baseFeeUpdateFraction": 3338477},
        "prague": {"target": 6, "max": 9, "baseFeeUpdateFraction": 5007716},
    })
    return {"config": config, "gasLimit": env["currentGasLimit"], "difficulty": "0x0",
            "baseFeePerGas": env["currentBaseFee"], "timestamp": hex(timestamp - 1), "alloc": snapshot["alloc"]}


def mine(port, engine_port, key, env, tx_hash, raw):
    # A pair of None values requests an ordinary empty Osaka block. The
    # timing demo advances the real chain through a full waiting window.
    assert (tx_hash is None) == (raw is None)
    expected = [] if raw is None else [raw]
    def engine(method, *params):
        return rpc(engine_port, method, *params, token=engine_token(key))

    parent = rpc(port, "eth_getBlockByNumber", "latest", False)
    state = {name: parent["hash"] for name in ("headBlockHash", "safeBlockHash", "finalizedBlockHash")}
    timestamp = int(parent["timestamp"], 16) + 1
    attributes = {"timestamp": hex(timestamp), "prevRandao": env["currentRandom"],
                  "suggestedFeeRecipient": env["currentCoinbase"], "withdrawals": env["withdrawals"],
                  "parentBeaconBlockRoot": env["parentBeaconBlockRoot"]}
    for attempt in range(3):
        attributes["timestamp"] = hex(timestamp + attempt)
        building = engine("engine_forkchoiceUpdatedV3", state, attributes)
        assert building["payloadStatus"]["status"] == "VALID"
        sleep(0.5)
        built = engine("engine_getPayloadV5", building["payloadId"])
        payload = built["executionPayload"]
        if payload["transactions"] == expected:
            break
    else:
        raise ValueError("Osaka payload builder did not select the admitted transaction")
    result = engine("engine_newPayloadV4", payload, [], attributes["parentBeaconBlockRoot"], built["executionRequests"])
    assert result["status"] == "VALID", result
    state["headBlockHash"] = payload["blockHash"]
    assert engine("engine_forkchoiceUpdatedV3", state, None)["payloadStatus"]["status"] == "VALID"
    if raw is None:
        return payload
    receipt = rpc(port, "eth_getTransactionReceipt", tx_hash)
    assert receipt["blockHash"] == payload["blockHash"]
    return receipt


@contextmanager
def osaka_node(geth, params, snapshot):
    """Start a disposable stock node, accessible only via loopback."""
    add_system_contracts(snapshot["alloc"], params)
    with TemporaryDirectory(prefix="adapter44-geth-") as directory:
        data = Path(directory)
        genesis_file = data / "genesis.json"
        genesis_file.write_text(json.dumps(genesis(snapshot)))
        key = secrets.token_bytes(32)
        jwt = data / "jwt.hex"
        jwt.write_text(key.hex())
        initialized = subprocess.run([geth, "--datadir", data, "init", genesis_file], capture_output=True, text=True)
        if initialized.returncode:
            raise RuntimeError(initialized.stderr)
        port, engine_port = free_ports()
        cmd = [geth, "--datadir", data, "--http", "--http.addr", "127.0.0.1", "--http.port", str(port),
               "--http.api", "eth,web3,txpool", "--authrpc.addr", "127.0.0.1", "--authrpc.port", str(engine_port),
               "--authrpc.jwtsecret", jwt, "--ipcdisable",
               "--nodiscover", "--maxpeers", "0", "--port", "0",
               "--discovery.port", "0", "--syncmode", "full"]
        log = data / "geth.log"
        with log.open("w") as file:
            node = subprocess.Popen(cmd, stdout=file, stderr=file)
        try:
            deadline = monotonic() + 15
            while node.poll() is None and monotonic() < deadline:
                try:
                    assert rpc(port, "eth_chainId") == "0x7a69"
                    break
                except URLError:
                    sleep(0.1)
            else:
                raise RuntimeError(log.read_text())
            version = rpc(port, "web3_clientVersion")
            assert version.startswith("Geth/v1.17.10-stable"), version
            yield port, engine_port, key, version
        finally:
            node.terminate()
            try:
                node.wait(timeout=10)
            except subprocess.TimeoutExpired:
                node.kill()
                node.wait()


WEI = 10**18
# Order is A, B, C. Check native balances after every mined transaction,
# independently of the client that generated the signed fixture.
ACCOUNT_STEPS = {
    "deposit-A":  ("A", [10, 0, 0], [0, 0, 0]),
    "A-B":        ("A", [7, 3, 0], [1, 0, 0]),
    "A-C":        ("A", [4, 3, 3], [2, 0, 0]),
    "B-C":        ("B", [4, 2, 4], [2, 1, 0]),
    "C-A":        ("C", [6, 2, 2], [2, 1, 1]),
    "withdraw-A": ("A", [0, 2, 2], [3, 1, 1]),
    "withdraw-B": ("B", [0, 0, 2], [3, 2, 1]),
    "withdraw-C": ("C", [0, 0, 0], [3, 2, 2]),
}


def check_debit(call, deployed, wallets, tx, result, deadline):
    # Decode the mined execute() input independently of the JS payment encoder.
    name = result["name"]
    sender, _, nonces = ACCOUNT_STEPS[name]
    recipient = wallets[sender] if name.startswith("withdraw-") else deployed["Account" + name[-1]]
    amount = {"A-B": 3, "A-C": 3, "B-C": 1, "C-A": 2,
              "withdraw-A": 6, "withdraw-B": 2, "withdraw-C": 2}[name] * WEI
    selector = call("web3_sha3", "0x" + b"execute(uint256,uint256,bytes,bytes)".hex())[:10]
    assert tx["input"][:10] == selector
    data = bytes.fromhex(tx["input"][10:])
    def word(i):
        return int.from_bytes(data[32*i:32*i+32], "big")
    assert word(0) == nonces["ABC".index(sender)] - 1 and word(1) == deadline
    assert (word(2), word(3), word(4)) == (128, 192, 32)
    assert data[160:192] == bytes.fromhex(recipient[2:]) + amount.to_bytes(12, "big")
    assert word(6) == 3084 and data[224+3084:] == bytes(20)
    result.update(actionBytes=word(4), authorizationBytes=word(6))


def check_accounts(call, deployed, wallets, tx, result, deposit_fee):
    name = result["name"]
    sender, expected, nonces = ACCOUNT_STEPS[name]
    assert tx["to"] == result["address"] == deployed["Account" + sender]
    assert int(tx["value"], 16) == (10 * WEI if name == "deposit-A" else 0)
    assert int(tx["gas"], 16) < 1_000_000
    held, payouts = {}, {}
    for i, who in enumerate("ABC"):
        address = deployed["Account" + who]
        assert int(call("eth_getStorageAt", address, "0x0", "latest"), 16) == nonces[i]
        held_wei = int(call("eth_getBalance", address, "latest"), 16)
        assert held_wei == expected[i] * WEI
        # Only A funded the deposit. The independent relay pays every debit fee.
        initial = 10**20 - 10 * WEI - deposit_fee if who == "A" else 0
        paid_wei = int(call("eth_getBalance", wallets[who], "latest"), 16) - initial
        assert paid_wei == ([6, 2, 2][i] * WEI if nonces[i] == [3, 2, 2][i] else 0)
        held[who], payouts[who] = held_wei // WEI, paid_wei // WEI
    assert sum(held.values()) + sum(payouts.values()) == 10
    result.update(heldETH=held, withdrawnETH=payouts, nonces=dict(zip("ABC", nonces)), eventMatched=True)


def counter_deployments(parallel):
    pair = ["ParallelKernel", "MLDSA44ParallelProfile"] if parallel else ["KeccakHelper", "MLDSA44PackedProfile"]
    return pair + ["PackedKey", "CounterService", "PackedCounterService", "PQAdapter"]


def action_costs(receipts):
    """One price per mined counter operation, with deployment excluded."""
    assert len(receipts) == 6 + len(ACTION_COUNTS)
    assert len({r["transactionHash"] for r in receipts}) == len(receipts)
    deployments = counter_deployments(receipts[0]["name"] == "ParallelKernel")
    assert [r["name"] for r in receipts] == deployments + list(ACTION_COUNTS)
    costs = {}
    for r in receipts:
        assert r["admitted"] is True and r["status"] == 1
        assert 0 < r["gasUsed"] <= CAP and 0 < r["signedBytes"] <= POOL_LIMIT - 1024
        if "headroomBytes" in r:
            assert r["headroomBytes"] == POOL_LIMIT - r["signedBytes"]
        if "effectiveGasPriceWei" in r or "feeWei" in r:
            assert "effectiveGasPriceWei" in r and "feeWei" in r
            assert int(r["feeWei"]) == r["gasUsed"] * int(r["effectiveGasPriceWei"]) >= 0
    for r in receipts[6:]:
        name = r["name"]
        assert r["eventMatched"] is True
        assert (r["nonce"], r["value"]) == ACTION_STATES[name.split("-")[1]]
        count = ACTION_COUNTS[name]
        costs[name] = dict(actions=count, gasUsed=r["gasUsed"], gasPerAction=r["gasUsed"] / count,
                           signedBytes=r["signedBytes"], headroomBytes=POOL_LIMIT - r["signedBytes"])
        if "feeWei" in r:
            costs[name]["feeWei"] = r["feeWei"]
    return costs


def run(binary, params, fixture):
    # Test accounts start funded. Every application and data contract must be
    # created by its own admitted, signed transaction, with no injected state.
    owner, relay = fixture["owner"].lower(), fixture["relay"].lower()
    assert owner != relay
    env = {"currentTimestamp": hex(fixture["start"]), "currentGasLimit": hex(30_000_000),
           "currentBaseFee": hex(1_000_000_000), "withdrawals": [],
           "currentCoinbase": "0x" + "00"*20, "currentRandom": "0x" + "11"*32,
           "parentBeaconBlockRoot": "0x" + "00"*32}
    snapshot = {"env": env, "alloc": {address: {"balance": hex(10**20)} for address in (owner, relay)}}
    parallel = fixture["steps"][0]["name"] == "ParallelKernel"
    profile = "ML-DSA-44/Fireblocks/" + ("parallel/v1" if parallel else "rows-23/v1")
    deployments = counter_deployments(parallel)
    actions = {"abi": "CounterService", "packed": "PackedCounterService", "standalone": "PQAdapter"}
    names = deployments + list(ACTION_COUNTS)
    fees = {"deployer": 0, "relay": 0}
    accounts = fixture.get("scenario") == "accounts44"
    if accounts:
        assert parallel
        wallets = {k: fixture["wallets"][k].lower() for k in "ABC"}
        assert len({owner, relay, *wallets.values()}) == 5
        snapshot["alloc"][wallets["A"]] = {"balance": hex(10**20)}
        deployments = deployments[:2] + [kind+who for who in "ABC" for kind in ("Key", "Account")]
        names = deployments + list(ACCOUNT_STEPS)
        deposit_fee = 0
        fees["A"] = 0
    assert [s["name"] for s in fixture["steps"]] == names
    deployed, receipts = {}, []
    with osaka_node(binary, params, snapshot) as (port, engine, key, version):
        def call(method, *args):
            return rpc(port, method, *args)

        for height, step in enumerate(fixture["steps"], 1):
            name, raw, address = step["name"], step["raw"], step["address"]
            creation = name in deployments
            if creation:
                assert call("eth_getCode", address, "latest") == "0x"
            signed_bytes = len(bytes.fromhex(raw[2:]))
            assert signed_bytes <= POOL_LIMIT - 1024
            txid = call("eth_sendRawTransaction", raw)
            assert txid == step["hash"]
            pool = call("txpool_status")
            assert int(pool["pending"], 16) == 1 and int(pool["queued"], 16) == 0
            assert call("eth_getRawTransactionByHash", txid) == raw
            receipt = mine(port, engine, key, env, txid, raw)
            assert receipt["transactionHash"] == txid and int(receipt["status"], 16) == 1
            assert int(receipt["blockNumber"], 16) == height
            tx = call("eth_getTransactionByHash", txid)
            assert tx["blockHash"] == receipt["blockHash"] and int(tx["chainId"], 16) == 31337
            payer = wallets["A"] if accounts and name == "deposit-A" else relay
            assert tx["from"] == (owner if creation else payer)
            gas = int(receipt["gasUsed"], 16)
            assert gas == step["gas"] and gas <= int(tx["gas"], 16) <= CAP, (name, gas, step["gas"])
            logs = [{k: log[k] for k in ("address", "topics", "data")} for log in receipt["logs"]]
            assert logs == step["logs"]
            result = {"name": name, "address": address, "transactionHash": txid,
                      "block": height, "blockHash": tx["blockHash"], "admitted": True, "status": 1,
                      "signedBytes": signed_bytes, "headroomBytes": POOL_LIMIT - signed_bytes,
                      "calldataBytes": len(bytes.fromhex(tx["input"][2:])), "gasUsed": gas}
            role = "deployer" if creation else "A" if name == "deposit-A" else "relay"
            price = int(receipt["effectiveGasPrice"], 16)
            fees[role] += gas * price
            if role != "A":
                assert int(call("eth_getBalance", tx["from"], "latest"), 16) == 10**20 - fees[role]
            result.update(payer=role, effectiveGasPriceWei=str(price), feeWei=str(gas * price))
            if creation:
                assert tx["to"] is None and receipt["contractAddress"] == address and not logs
                code = call("eth_getCode", address, "latest")
                assert len(bytes.fromhex(code[2:])) == step["codeBytes"] <= 24576
                assert call("web3_sha3", code) == step["codeHash"]
                deployed[name] = address
                result.update(codeBytes=step["codeBytes"], codeHash=step["codeHash"])
            elif accounts:
                if name == "deposit-A":
                    assert tx["input"] == "0x"
                    deposit_fee = fees["A"]
                else:
                    check_debit(call, deployed, wallets, tx, result, fixture["start"] + 3600)
                check_accounts(call, deployed, wallets, tx, result, deposit_fee)
            else:
                prefix, op = name.split("-")
                if parallel:
                    assert gas <= int(tx["gas"], 16) < 1_000_000
                assert tx["to"] == address == deployed[actions[prefix]]
                assert len(logs) == 1 and logs[0]["address"] == address
                # nonce and value are the two storage words in all three services.
                state = tuple(int(call("eth_getStorageAt", address, hex(slot), "latest"), 16)
                              for slot in (0, 1))
                assert state == (step["nonce"], step["value"]) == ACTION_STATES[op]
                result.update(nonce=state[0], value=state[1], eventMatched=True)
            receipts.append(result)
        if accounts:
            for role, address in (("deployer", owner), ("relay", relay)):
                assert int(call("eth_getBalance", address, "latest"), 16) == 10**20 - fees[role]
    if parallel:
        assert receipts[0]["codeHash"] == "0x308a85a0036db31739493d0849717dd61644b679d3ea7719f3c85657744520ff"
        assert receipts[2]["codeBytes"] == 14785 and receipts[2]["gasUsed"] < 3_300_000
    if accounts:
        assert len({receipts[i]["codeHash"] for i in (2, 4, 6)}) == 3
        assert all(receipts[i]["codeBytes"] == 14785 for i in (2, 4, 6))
        def total(items):
            return sum(r["gasUsed"] for r in items)
        assert total(receipts[:2]) < 4_400_000 and total(receipts) < 22_500_000
        return {"client": version, "fork": "Osaka", "chainId": 31337, "profile": profile,
                "wallets": wallets, "accounts": {k: deployed["Account"+k] for k in "ABC"},
                "depositedETH": 10, "withdrawnETH": receipts[-1]["withdrawnETH"],
                "remainingETH": sum(receipts[-1]["heldETH"].values()),
                "feesWei": {k: str(v) for k, v in fees.items()}, "totalFeeWei": str(sum(fees.values())),
                "gas": {"sharedVerifier": total(receipts[:2]), "threeAccounts": total(receipts[2:8]),
                        "deposit": receipts[8]["gasUsed"], "transfers": total(receipts[9:13]),
                        "withdrawals": total(receipts[13:]), "total": total(receipts)},
                "receipts": receipts}
    shared = sum(r["gasUsed"] for r in receipts[:3])
    if parallel:
        assert sum(r["gasUsed"] for r in receipts[:6]) < 9_500_000
    return {"client": version, "fork": "Osaka", "chainId": 31337,
            "profile": profile, "sharedGas": shared,
            "feesWei": {k: str(v) for k, v in fees.items()}, "totalFeeWei": str(sum(fees.values())),
            "actionCosts": action_costs(receipts),
            "setupGas": {r["name"]: shared + r["gasUsed"] for r in receipts[3:6]},
            "allDeploymentsGas": sum(r["gasUsed"] for r in receipts[:6]), "receipts": receipts}


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--geth", type=Path)
    parser.add_argument("--geth-params", type=Path)
    parser.add_argument("--costs", action="store_true", help="Summarize saved counter receipts offline")
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    if args.costs:
        if args.geth or args.geth_params:
            parser.error("--costs takes only a saved counter report")
        records = json.loads(args.fixture.read_bytes())
        reports = records if isinstance(records, list) else [records]
        assert reports
        for report in reports:
            assert report["fork"] == "Osaka" and report["chainId"] == 31337
        output = [dict(profile=r["profile"], actionCosts=action_costs(r["receipts"])) for r in reports]
    else:
        if not args.geth or not args.geth_params:
            parser.error("a new replay requires --geth and --geth-params")
        output = run(args.geth.resolve(), args.geth_params, json.loads(args.fixture.read_bytes()))
    print(json.dumps(output, indent=2))
