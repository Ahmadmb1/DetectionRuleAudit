# Copyright (c) 2026 Ahmed Almutairi. All rights reserved.
# Licensed for limited evaluation only; see LICENSE.
"""Read-only importers for a single workspace per assessment."""
import csv
import json
from pathlib import Path
from engine import InputError, parse_ts

PRODUCTS=("normalized","elastic","sentinel","wazuh","splunk")


def read(path):
    p=Path(path)
    with p.open(encoding="utf-8-sig", newline="") as f:
        if p.suffix.lower()==".csv":
            return list(csv.DictReader(f))
        try:
            return json.load(f)
        except json.JSONDecodeError as e:
            if e.msg!="Extra data":
                raise
            f.seek(0)
            return [json.loads(line) for line in f if line.strip()]


def flag(v):
    if type(v) is bool:
        return v
    if str(v).lower() in ("true","1","false","0"):
        return str(v).lower() in ("true","1")
    raise InputError("Missing or invalid enabled/disabled flag")


def key(value):
    if type(value) not in (int,str) or not str(value).strip():
        raise InputError("Missing record identifier")
    return str(value)


def rule(rid,name,enabled,language="",logic="",created=None):
    return dict(id=key(rid),name=name or key(rid),enabled=flag(enabled),
                language=language,logic=logic or "",created_at=created)


def identify(obj):
    if isinstance(obj,dict):
        if "rules" in obj:
            return "normalized"
        if "value" in obj or "resources" in obj or ("kind" in obj and "properties" in obj):
            return "sentinel"
        if "entry" in obj:
            return "splunk"
        if isinstance(obj.get("data"),dict) and "affected_items" in obj["data"]:
            return "wazuh"
        if isinstance(obj.get("data"),list):
            obj=obj["data"]
    if isinstance(obj,list) and obj:
        obj=obj[0]
    if isinstance(obj,dict):
        if "rule_id" in obj and "enabled" in obj:
            return "elastic"
        if "disabled" in obj and "search" in obj:
            return "splunk"
        if "id" in obj and "status" in obj and "description" in obj:
            return "wazuh"
        if "kind" in obj and "properties" in obj:
            return "sentinel"
    raise InputError("Unknown inventory. Supply --product and a supported rule export.")


def convert(obj,product="auto"):
    if product=="auto":
        product=identify(obj)
    if product=="normalized":
        if not isinstance(obj,dict) or "rules" not in obj:
            raise InputError("Expected normalized inventory")
        return obj,product,[]
    data={"rules":[],"executions":[]}
    warnings=[]
    root=obj if isinstance(obj,dict) else {}
    rows=obj if isinstance(obj,list) else [obj]
    total=None
    if product=="elastic":
        rows=root.get("data",rows)
        total=root.get("total")
    elif product=="sentinel":
        rows=root.get("value",root.get("resources",rows))
        if root.get("nextLink"):
            warnings.append("Partial inventory: Sentinel nextLink present.")
    elif product=="wazuh":
        if root.get("error"):
            raise InputError("Wazuh API reported an error")
        block=root.get("data",{})
        rows=block.get("affected_items",rows)
        total=block.get("total_affected_items")
        if block.get("failed_items") or block.get("total_failed_items"):
            warnings.append("Partial inventory: failed items reported.")
    elif product=="splunk":
        rows=root.get("entry",rows)
        total=root.get("paging",{}).get("total")
        warnings.append("Saved searches may include reports. Supply only relevant searches.")
    else:
        raise InputError("Unsupported product")
    if not isinstance(rows,list):
        raise InputError("Expected list of rules")
    if total is not None and int(total)!=len(rows):
        warnings.append("Partial inventory: %d rows supplied, %s reported."%(len(rows),total))
    skipped=0
    for row in rows:
        if not isinstance(row,dict):
            raise InputError("Invalid rule object")
        if product=="elastic":
            if "rule_id" not in row and ("exported_count" in row or "attributes" in row or "exported_rules_count" in row or "item_id" in row or "list_id" in row):
                skipped+=1
                continue
            r=rule(row["rule_id"],row.get("name"),row["enabled"],row.get("language") or row.get("type",""),row.get("query"),row.get("created_at"))
            x=(row.get("execution_summary") or {}).get("last_execution") or {}
            if x.get("date"):
                status=str(x.get("status","")).lower()
                data["executions"].append(dict(rule_id=r["id"],timestamp=x["date"],status=status,message=x.get("message")))
            if row.get("index"):
                r["source_ids"]=row["index"]
        elif product=="sentinel":
            if "type" in row and not str(row["type"]).lower().endswith("/alertrules"):
                skipped+=1
                continue
            props=row["properties"]
            rid=key(row["name"]).split("/")[-1]
            if rid.startswith("[") or rid.endswith("]") or not row.get("kind"):
                raise InputError("Use resolved Sentinel API names, not ARM expressions")
            r=rule(rid,props.get("displayName"),props["enabled"],"kql",props.get("query"))
            if isinstance(row.get("id"),str) and row["id"].startswith("/") and row["id"].endswith("/"+rid):
                r["resource_id"]=row["id"]
        elif product=="wazuh":
            status=str(row["status"]).lower()
            if status not in ("enabled","disabled"):
                raise InputError("Expected Wazuh enabled/disabled status")
            r=rule(row["id"],row.get("description"),status=="enabled")
        else:
            c=row.get("content",row)
            title=row.get("name") or row.get("title")
            rid=row.get("id") or title
            r=rule(rid,title,not flag(c["disabled"]),"spl",c["search"])
            if "is_scheduled" in c and not flag(c["is_scheduled"]):
                warnings.append("Not scheduled: "+r["id"]+" (may be intentional)")
        data["rules"].append(r)
    if skipped:
        warnings.append("Excluded %d non-rule or metadata records."%skipped)
    return data,product,warnings


def import_alerts(obj,product):
    rows=obj if isinstance(obj,list) else [obj]
    if isinstance(obj,dict) and "hits" in obj:
        rows=obj["hits"]["hits"]
        total=obj["hits"].get("total",len(rows))
        if isinstance(total,dict):
            if total.get("relation","eq")!="eq":
                raise InputError("Incomplete search hits")
            total=total["value"]
        if int(total)!=len(rows):
            raise InputError("Incomplete search hits. Supply all records as NDJSON.")
    result=[]
    for row in rows:
        if "rule_id" in row and "timestamp" in row:
            rid,t=row["rule_id"],row["timestamp"]
        elif product=="wazuh":
            rid,t=row["rule"]["id"],row["timestamp"]
        elif product=="elastic":
            src=row.get("_source",row)
            rid=src.get("kibana.alert.rule.rule_id") or src["kibana"]["alert"]["rule"]["rule_id"]
            t=src["@timestamp"]
        else:
            raise InputError("Expected rule_id,timestamp")
        if not parse_ts(t):
            raise InputError("Alert has no timestamp")
        result.append(dict(rule_id=key(rid),timestamp=t))
    return result


def enrich(data,product,warnings,alerts=None,history=None,extra=None):
    """Update a single inventory in place and return structured join diagnostics."""
    index={r["id"]:r for r in data["rules"]}
    aliases={r["resource_id"]:r["id"] for r in data["rules"] if product=="sentinel" and r.get("resource_id")}
    excluded=set()
    if alerts is not None:
        data.setdefault("alerts",[]).extend(import_alerts(alerts,product))
    if extra is not None:
        if not isinstance(extra,dict) or set(extra)-{"sources","fields","executions","dependencies","out_of_scope_rule_ids"}:
            raise InputError("Unexpected evidence keys")
        ids=extra.get("out_of_scope_rule_ids",[])
        if not isinstance(ids,list) or any(not isinstance(x,str) or not x.strip() for x in ids):
            raise InputError("Expected list of explicitly excluded rule IDs")
        excluded=set(ids)
        if excluded.intersection(index) or excluded.intersection(aliases):
            raise InputError("An in-scope rule cannot be excluded")
        for k in ("sources","fields","executions"):
            if not isinstance(extra.get(k,[]),list):
                raise InputError("Expected list in "+k)
            data.setdefault(k,[]).extend(extra.get(k,[]))
        for rid,m in extra.get("dependencies",{}).items():
            if rid not in index or not isinstance(m,dict):
                raise InputError("Bad dependency mapping")
            index[rid].update(source_ids=list(m),fields_by_source=m)
    if history:
        if alerts is None and "alerts" not in data:
            raise InputError("History requires an explicit alert dataset (use [] for verified zero alerts)")
        data.setdefault("meta",{})["alert_history_start"]=history
    stats={}
    for k in ("alerts","executions"):
        matched=[]
        unknown=outside=0
        for record in data.get(k,[]):
            if not isinstance(record,dict):
                raise InputError("Invalid evidence record")
            rid=key(record["rule_id"])
            rid=aliases.get(rid,rid)
            if rid in index:
                matched.append(dict(record,rule_id=rid))
            elif rid in excluded:
                outside+=1
            else:
                unknown+=1
        if k in data:
            data[k]=matched
        stats[k]=dict(matched=len(matched),unmatched=unknown,excluded=outside)
        if outside:
            warnings.append("%d %s explicitly out of scope."%(outside,k))
        if unknown:
            warnings.append("%d %s with unresolved IDs were excluded."%(unknown,k))
            if k=="alerts":
                removed=data.get("meta",{}).pop("alert_history_start",None)
                if removed:
                    stats[k]["withheld_history_start"]=removed
                    warnings.append("History assertion withheld: verify ID mapping or declare specific out-of-scope IDs.")
    return stats
