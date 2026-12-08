import json, sys, urllib.request, urllib.error
BASE="http://127.0.0.1:8780/api/v1"; creds=json.load(open(sys.argv[1])); P=creds["tenants"]["lab-alpha"]["principals"]
cap=json.load(open(sys.argv[2])); eid=cap["evidence_id"]
def call(tok,m,p,b=None):
    h={"Host":"127.0.0.1","Accept":"application/json"}; d=None
    if tok: h["Authorization"]="Bearer "+tok
    if b is not None: d=json.dumps(b).encode(); h["Content-Type"]="application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(BASE+p,data=d,method=m,headers=h)) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read())
tok={u:call(None,"POST","/auth/login",{"tenant":"lab-alpha","username":u,"password":P[u]["password"]})[1]["token"] for u in ("forensic","custodian","custodian-2")}
s=cap["samples"]
st,n=call(tok["custodian"],"GET",f"/provenance/lookup?type=EVIDENCE&key={eid}"); nid=n["node_id"]
st,g=call(tok["custodian"],"GET",f"/provenance/nodes/{nid}/graph?direction=reverse&max_depth=6&max_nodes=500&max_fanout=50"); s["provenance.graph.reverse"]={"request":"GET graph reverse","status":st,"body":g}
st,g2=call(tok["custodian"],"GET",f"/provenance/nodes/{nid}/graph?direction=reverse&max_depth=1&max_nodes=1&max_fanout=1"); s["provenance.graph.reverse.partial"]={"request":"GET graph reverse budget 1","status":st,"body":g2}
edge=(g.get("edges") or [{}])[0].get("edge_id")
if edge:
    st,j=call(tok["forensic"],"POST",f"/provenance/edges/{edge}/disputes",{"reason":"F03.01 capture dispute of derived edge"}); s["provenance.dispute"]={"request":"POST dispute","status":st,"body":j}
    cid=j.get("conflict_id")
    st,j=call(tok["forensic"],"POST",f"/provenance/conflicts/{cid}/reviews",{"decision":"RESOLVED","reason":"Raiser tries to resolve own conflict"}); s["provenance.review.by_raiser"]={"request":"POST review raiser","status":st,"body":j}
    st,j=call(tok["custodian"],"POST",f"/provenance/conflicts/{cid}/reviews",{"decision":"UNDER_REVIEW","reason":"Independent review started"}); s["provenance.review"]={"request":"POST review","status":st,"body":j}
    st,j=call(tok["custodian"],"GET",f"/provenance/nodes/{nid}/graph?direction=reverse&max_depth=6&max_nodes=500&max_fanout=50"); s["provenance.graph.conflicted"]={"request":"GET graph after dispute","status":st,"body":j}
    srcs=[e for e in g["edges"]]; 
    st,j=call(tok["forensic"],"POST","/provenance/edges",{"edge_type":srcs[0]["type"],"source_node_id":srcs[0]["source"],"target_node_id":srcs[0]["target"]}); s["provenance.append.duplicate"]={"request":"POST edge duplicate","status":st,"body":j}
    st,j=call(tok["forensic"],"POST","/provenance/edges",{"edge_type":"derived_from","source_node_id":srcs[0]["target"],"target_node_id":srcs[0]["source"]}); s["provenance.append.reverse"]={"request":"POST edge reverse","status":st,"body":j}
json.dump(cap,open(sys.argv[2],"w"),indent=1,default=str)
for k in ["provenance.graph.reverse","provenance.graph.reverse.partial","provenance.dispute","provenance.review.by_raiser","provenance.review","provenance.graph.conflicted","provenance.append.duplicate","provenance.append.reverse"]:
    v=s.get(k); 
    if v: print(v["status"],k, json.dumps(v["body"])[:700])
