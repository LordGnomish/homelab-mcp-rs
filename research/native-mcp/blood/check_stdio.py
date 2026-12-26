"""Run the built synthetic stdio binary, without real accounts or network."""
import json
import pathlib
import subprocess
import sys

binary = pathlib.Path(sys.argv[1]).resolve()

def req(i, method, params):
    return {"jsonrpc":"2.0","id":i,"method":method,"params":params}

def run(messages):
    payload = "\n".join(json.dumps(m) for m in messages) + "\n"
    p = subprocess.run([str(binary)], input=payload, text=True, capture_output=True, timeout=10)
    assert p.returncode == 0 and not p.stderr, (p.returncode, p.stderr[:200])
    return {str(x.get("id")):x for x in map(json.loads,p.stdout.splitlines())}

def verify(res, list_id, ok_id, bad_id, unknown_id):
    tools = res[str(list_id)]["result"]["tools"]
    assert [t["name"] for t in tools] == ["fixture_status"]
    assert tools[0]["annotations"]["readOnlyHint"] is True
    assert tools[0]["annotations"]["destructiveHint"] is False
    result = res[str(ok_id)]["result"]
    assert not result.get("isError",False) and result["content"] == [{"type":"text","text":"synthetic-status-ok"}]
    for i in [bad_id,unknown_id]:
        row=res[str(i)]
        assert "error" in row or row.get("result",{}).get("isError") is True
        assert "synthetic-status-ok" not in json.dumps(row)

legacy = [
    req(1,"initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"research-test","version":"0"}}),
    {"jsonrpc":"2.0","method":"notifications/initialized"},
    req(2,"tools/list",{}),
    req(3,"tools/call",{"name":"fixture_status","arguments":{"probe":True}}),
    req(4,"tools/call",{"name":"fixture_status","arguments":{"probe":True,"unexpected":1}}),
    req(5,"tools/call",{"name":"unknown","arguments":{}}),
]
r=run(legacy)
assert r["1"]["result"]["protocolVersion"] == "2025-11-25"
verify(r,2,3,4,5)
meta={"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}
modern=[
    req(6,"tools/list",{"_meta":meta}),
    req(7,"tools/call",{"_meta":meta,"name":"fixture_status","arguments":{"probe":True}}),
    req(8,"tools/call",{"_meta":meta,"name":"fixture_status","arguments":{"probe":True,"unexpected":1}}),
    req(9,"tools/call",{"_meta":meta,"name":"unknown","arguments":{}})
]
verify(run(modern),6,7,8,9)
print("Synthetic SDK stdio: legacy and modern sequences PASS")
