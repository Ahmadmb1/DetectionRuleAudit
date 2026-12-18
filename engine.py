# Copyright (c) 2026 Ahmed Almutairi. All rights reserved.
# Licensed for limited evaluation only; see LICENSE.
"""DetectionRuleAudit deterministic inventory and health checks. See README.md."""
import math
from collections import defaultdict
from datetime import datetime, timedelta, timezone

UTC = timezone.utc
FAIL_STATUSES = {"partial failure", "failed", "failure", "error"}
OK_STATUSES = {"success", "succeeded", "ok"}
SKIP_STATUSES = {"skipped", "skip"}

DEFAULTS = {
    "silent_days": 90,
    "exec_days": 7,
    "field_days": 7,
    "default_gap_hours": 24.0,
    "ignore_case": False,
}


class InputError(Exception):
    pass


def parse_ts(v, label="timestamp"):
    if v is None or v == "":
        return None
    try:
        if isinstance(v, bool):
            raise ValueError
        if isinstance(v, (int, float)):
            return datetime.fromtimestamp(v / 1000 if v > 1e11 else v, tz=UTC)
        s = str(v).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        if len(s)>15 and s[-5] in "+-" and s[-4:].isdigit():
            s=s[:-2]+":"+s[-2:]
        dt = datetime.fromisoformat(s)
        return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)
    except (ValueError, OverflowError, OSError):
        raise InputError("Invalid %s: %r" % (label, v))


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def finding(check, status, kind, subject_type, subject_id, name, detail, **evidence):
    return {"check": check, "status": status, "kind": kind,
            "subject_type": subject_type, "subject_id": subject_id,
            "name": name, "detail": detail, "evidence": evidence}


def validate(data, now, cfg):
    if not isinstance(data, dict):
        raise InputError("Top-level JSON must be an object.")
    rules = data.get("rules")
    if not isinstance(rules, list) or not rules:
        raise InputError("'rules' must be a non-empty list.")
    for k in DEFAULTS:
        if k != "ignore_case" and (type(cfg[k]) not in (int,float) or not math.isfinite(cfg[k]) or not 0 < cfg[k] <= 365000):
            raise InputError("Invalid threshold: "+k)
    if not isinstance(data.get("meta",{}),dict):
        raise InputError("meta must be an object")
    def timestamp(v):
        dt = parse_ts(v)
        if dt and dt > now:
            raise InputError("Future timestamp relative to assessment: "+iso(dt))
    timestamp(data.get("meta",{}).get("alert_history_start"))
    seen = set()
    for i, r in enumerate(rules):
        if not isinstance(r, dict) or not r.get("id"):
            raise InputError("rules[%d] has no 'id'." % i)
        if not isinstance(r["id"],str) or not r["id"].strip():
            raise InputError("Rule IDs must be non-empty strings")
        if type(r.get("enabled", True)) is not bool:
            raise InputError("enabled must be boolean")
        for key in ("name","language","logic"):
            if key in r and not isinstance(r[key],str):
                raise InputError(key+" must be a string")
        for k in ("source_ids","required_fields"):
            if not isinstance(r.get(k,[]),list) or not all(isinstance(x,str) and x for x in r.get(k,[])):
                raise InputError(k+" must be a string list")
        mapping=r.get("fields_by_source",{})
        if not isinstance(mapping,dict) or any(k not in r.get("source_ids",[]) or not isinstance(v,list) or not all(isinstance(x,str) and x for x in v) for k,v in mapping.items()):
            raise InputError("Invalid fields_by_source")
        timestamp(r.get("created_at"))
        timestamp(r.get("last_alert_at"))
        if r["id"] in seen:
            raise InputError("Duplicate rule id: %r" % r["id"])
        seen.add(r["id"])
    for key in ("alerts", "executions", "sources", "fields"):
        if key in data and not isinstance(data[key], list):
            raise InputError("'%s' must be a list." % key)
    for key in ("alerts","executions","fields"):
        for item in data.get(key,[]):
            required=("source_id","field") if key=="fields" else ("rule_id",)
            if not isinstance(item,dict) or any(not isinstance(item.get(k),str) or not item[k] for k in required):
                raise InputError("Invalid record in "+key)
            t=item.get("last_seen_at" if key=="fields" else "timestamp")
            if key!="fields" and not parse_ts(t):
                raise InputError("Missing timestamp in "+key)
            timestamp(t)
    sources=set()
    for i, s in enumerate(data.get("sources", [])):
        if not isinstance(s, dict) or not s.get("id"):
            raise InputError("sources[%d] has no 'id'." % i)


        if not isinstance(s["id"],str) or s["id"] in sources:
            raise InputError("Invalid or repeated source ID")
        sources.add(s["id"])
        timestamp(s.get("last_event_at"))
        gap=s.get("expected_max_gap_hours",24)
        if type(gap) not in (int,float) or not math.isfinite(gap) or gap<=0:
            raise InputError("Invalid source gap")
        if not isinstance(s.get("maintenance",[]),list):
            raise InputError("Invalid maintenance")
        for w in s.get("maintenance",[]):
            if not isinstance(w,dict) or not parse_ts(w.get("start")) or not parse_ts(w.get("end")) or parse_ts(w["start"])>=parse_ts(w["end"]):
                raise InputError("Invalid maintenance interval")


# ---------------------------------------------------------------- checks
def check_sources(data, now, cfg, rules_by_source):
    out, state = [], {}
    for s in data.get("sources", []):
        sid = s["id"]
        last = parse_ts(s.get("last_event_at"), "sources.last_event_at")
        max_gap = float(s.get("expected_max_gap_hours") or cfg["default_gap_hours"])
        affected = sorted(rules_by_source.get(sid, []))
        if last is None:
            state[sid] = "unknown"
            out.append(finding("source_stalled", "unknown", "no_last_event", "source", sid, sid,
                               "No last_event_at provided; cannot judge this source.",
                               affected_rules=affected))
            continue
        gap_h = (now - last).total_seconds() / 3600.0
        if gap_h <= max_gap:
            state[sid] = "ok"
            continue
        maint = None
        for w in s.get("maintenance", []) or []:
            ws, we = parse_ts(w.get("start")), parse_ts(w.get("end"))
            if ws and we and ws <= now and we >= last and (now-we).total_seconds() <= max_gap*3600:
                maint = {"start": iso(ws), "end": iso(we)}
                break
        ev = dict(last_event_at=iso(last), silent_hours=round(gap_h, 1),
                  threshold_hours=max_gap, affected_rules=affected)
        if maint:
            state[sid] = "maintenance"
            out.append(finding("source_stalled", "review", "silent_during_maintenance", "source", sid, sid,
                               "Silent %.1fh (limit %.1fh) but a maintenance window overlaps; confirm it is expected."
                               % (gap_h, max_gap), maintenance_window=maint, **ev))
        else:
            state[sid] = "stalled"
            out.append(finding("source_stalled", "finding", "stalled", "source", sid, sid,
                               "No events for %.1fh (limit %.1fh)." % (gap_h, max_gap), **ev))
    for sid in sorted(set(rules_by_source)-set(state)):
        state[sid]="unknown"
        out.append(finding("source_stalled","unknown","missing_source","source",sid,sid,
                           "Referenced source absent from inventory.",affected_rules=rules_by_source[sid]))
    return out, state


def check_silent(data, now, cfg, rules):
    out = []
    win_start = now - timedelta(days=cfg["silent_days"])
    hist = parse_ts((data.get("meta") or {}).get("alert_history_start"), "meta.alert_history_start")
    alerts = defaultdict(list)
    for a in data.get("alerts", []):
        ts = parse_ts(a.get("timestamp"), "alerts.timestamp")
        if ts and a.get("rule_id"):
            alerts[a["rule_id"]].append(ts)
    for r in rules:
        if not r.get("enabled", True):
            continue
        rid, name = r["id"], r.get("name", r["id"])
        explicit = r.get("last_alert_at") not in (None, "")
        last = parse_ts(r.get("last_alert_at"), "rules.last_alert_at") if explicit else None
        if alerts.get(rid):
            m = max(alerts[rid])
            last = max(last, m) if last else m
        if last and last >= win_start:
            continue
        created = parse_ts(r.get("created_at"), "rules.created_at")
        base = dict(window_days=cfg["silent_days"], last_alert_at=iso(last))
        if created and created > win_start:
            out.append(finding("silent_rule", "unknown", "too_new", "rule", rid, name,
                               "Rule is younger than the window; silence is not meaningful yet.",
                               created_at=iso(created), **base))
        elif explicit or (hist and hist <= win_start):
            out.append(finding("silent_rule", "review", "silent", "rule", rid, name,
                               "No alert in %d days. Silent is not the same as broken: it may be a rare-event rule."
                               % cfg["silent_days"], **base))
        elif hist is None:
            out.append(finding("silent_rule", "unknown", "no_alert_history", "rule", rid, name,
                               "No alert-history coverage declared (meta.alert_history_start) "
                               "and no last_alert_at; cannot judge.", **base))
        else:
            out.append(finding("silent_rule", "unknown", "alert_history_too_short", "rule", rid, name,
                               "Alert history covers only %d days." % (now - hist).days,
                               history_start=iso(hist), **base))
    return out


def check_executions(data, now, cfg, rules):
    out = []
    since = now - timedelta(days=cfg["exec_days"])
    runs = defaultdict(list)
    for e in data.get("executions", []):
        ts = parse_ts(e.get("timestamp"), "executions.timestamp")
        if ts and e.get("rule_id") and ts >= since:
            runs[e["rule_id"]].append((ts, str(e.get("status", "")).lower().strip(), e.get("message")))

    for r in rules:
        if not r.get("enabled", True):
            continue
        rid, name = r["id"], r.get("name", r["id"])
        rr = sorted(runs.get(rid, []), key=lambda x:x[0])
        if not rr:
            if not data.get("executions"):
                out.append(finding("execution","unknown","no_run_history","rule",rid,name,"No execution data supplied."))
            else:
                out.append(finding("execution", "unknown", "no_recent_runs", "rule", rid, name,
                                   "No execution records in the last %d days." % cfg["exec_days"],
                                   window_days=cfg["exec_days"]))
            continue
        fails = [x for x in rr if x[1] in FAIL_STATUSES]
        skips = [x for x in rr if x[1] in SKIP_STATUSES]
        last_ts, last_status, last_msg = rr[-1]
        ev = dict(runs=len(rr), failed=len(fails), skipped=len(skips),
                  last_run=iso(last_ts), last_status=last_status,
                  last_error=(fails[-1][2] if fails else None), window_days=cfg["exec_days"])
        if last_status in FAIL_STATUSES:
            out.append(finding("execution", "finding", "failing", "rule", rid, name,
                               "Latest run failed (%d of %d runs failed)." % (len(fails), len(rr)), **ev))
        elif last_status not in OK_STATUSES | SKIP_STATUSES:
            out.append(finding("execution","unknown","unknown_status","rule",rid,name,"Unknown latest execution state.",**ev))
        elif fails:
            out.append(finding("execution", "review", "intermittent_failures", "rule", rid, name,
                               "%d of %d recent runs failed; latest status recorded separately." % (len(fails), len(rr)), **ev))
        elif any(x[1] not in OK_STATUSES | SKIP_STATUSES for x in rr):
            out.append(finding("execution","unknown","unknown_status","rule",rid,name,"Unrecognized execution state.",**ev))
        elif skips:
            out.append(finding("execution", "review", "skipped_runs", "rule", rid, name,
                               "%d skipped runs: detection coverage had gaps during those periods." % len(skips), **ev))
    return out


def check_fields(data, now, cfg, rules, src_state):
    out = []
    since = now - timedelta(days=cfg["field_days"])
    inv = {}
    complete = {s["id"] for s in data.get("sources",[]) if s.get("fields_complete") is True}
    for f in data.get("fields", []):
        if f.get("source_id") and f.get("field"):
            key=(f["source_id"],f["field"])
            dt=parse_ts(f.get("last_seen_at"))
            if key not in inv or (dt and (not inv[key] or dt>inv[key])):
                inv[key]=dt
    inv_sources = {k[0] for k in inv}
    for r in rules:
        if not r.get("enabled", True):
            continue
        rid, name = r["id"], r.get("name", r["id"])
        req, srcs = r.get("required_fields") or [], r.get("source_ids") or []
        mapping=r.get("fields_by_source",{})
        if not srcs or (not req and not mapping):
            out.append(finding("missing_field", "unknown", "rule_dependencies_undeclared", "rule", rid, name,
                               "Rule does not declare required_fields and/or source_ids."))
            continue
        for sid in srcs:
            if sid not in inv_sources:
                out.append(finding("missing_field", "unknown", "no_field_inventory", "rule", rid, name,
                                   "No field inventory for source %r." % sid, source_id=sid))
                continue
            if src_state.get(sid) in ("stalled", "maintenance"):
                out.append(finding("missing_field", "review", "source_down_field_state_undetermined",
                                   "rule", rid, name,
                                   "Source %r is down; field state cannot be judged (root cause is the source)." % sid,
                                   source_id=sid))
                continue
            fields=mapping.get(sid,req if len(srcs)==1 else [])
            if not fields or src_state.get(sid)!="ok":
                out.append(finding("missing_field","unknown","uncertain_dependencies","rule",rid,name,
                                   "Source state or per-source field mapping unknown.",source_id=sid))
                continue
            for fld in fields:
                seen = inv.get((sid, fld))
                if (sid, fld) not in inv:
                    out.append(finding("missing_field", "finding" if sid in complete else "unknown", "never_observed", "rule", rid, name,
                                       "Field %r not observed in source %r (inventory lookback may be limited)." % (fld, sid),
                                       source_id=sid, field=fld))
                elif seen is None:
                    out.append(finding("missing_field","unknown","no_field_time","rule",rid,name,"No field timestamp.",field=fld,source_id=sid))
                elif seen < since:
                    out.append(finding("missing_field", "finding", "disappeared", "rule", rid, name,
                                       "Field %r last seen %s in source %r (limit %d days)."
                                       % (fld, iso(seen) or "never", sid, cfg["field_days"]),
                                       source_id=sid, field=fld, last_seen_at=iso(seen),
                                       window_days=cfg["field_days"]))
    return out


def normalize_logic(text, ignore_case, language=""):
    """Textual candidate matching only. Preserve quoted bytes and unknown syntax."""
    kusto=language.lower() in ("kql","kusto")
    out=[]
    i=0
    while i<len(text):
        c=text[i]
        if c.isspace():
            if out and out[-1]!=" ":
                out.append(" ")
            i+=1
        elif text.startswith("//",i) and kusto:
            end=text.find("\n",i)
            i=len(text) if end<0 else end
        elif c in ("'", '"'):
            start=i
            if text.startswith(c*3,i) or (i and text[i-1]=="@"):
                return text
            i+=1
            while i<len(text):
                if text[i]=="\\":
                    i+=2
                elif text[i]==c:
                    i+=1
                    if i>=len(text) or text[i]!=c:
                        break
                    i+=1
                else:
                    i+=1
            else:
                return text
            out.append(text[start:i])
        elif c in ("#","\\",chr(96)) or text.startswith(("--","/*","//"),i):
            return text
        else:
            out.append(c.lower() if ignore_case else c)
            i+=1
    return "".join(out).strip() or text


def check_duplicates(rules, cfg):
    groups = defaultdict(list)
    for r in rules:
        logic = r.get("logic")
        if not logic or not str(logic).strip():
            continue
        groups[(str(r.get("language", "")).lower(), normalize_logic(logic, cfg["ignore_case"], r.get("language","")))].append(r)
    out = []
    for (lang, _), rs in groups.items():
        if len(rs) > 1:
            ids = sorted(r["id"] for r in rs)
            out.append(finding("duplicate_rule", "review", "identical_logic", "rule_group", ",".join(ids),
                               " / ".join(r.get("name", r["id"]) for r in rs),
                               "%d rules have matching query text%s. Compare scope and settings manually."
                               % (len(rs), ", case-insensitive" if cfg["ignore_case"] else ""),
                               rule_ids=ids, language=lang,
                               enabled=[bool(r.get("enabled", True)) for r in rs]))
    return out


# ---------------------------------------------------------------- engine
def run(data, now=None, **overrides):
    cfg = dict(DEFAULTS)
    cfg.update({k: v for k, v in overrides.items() if v is not None})
    now = now or datetime.now(UTC)
    validate(data,now,cfg)
    rules = data["rules"]
    rules_by_source = defaultdict(list)
    for r in rules:
        if r.get("enabled", True):
            for s in r.get("source_ids") or []:
                rules_by_source[s].append(r["id"])

    src_findings, src_state = check_sources(data, now, cfg, rules_by_source)
    findings = (src_findings + check_silent(data, now, cfg, rules)
                + check_executions(data, now, cfg, rules)
                + check_fields(data, now, cfg, rules, src_state)
                + check_duplicates(rules, cfg))

    if not data.get("sources") and not rules_by_source:
        findings.append(finding("source_stalled","unknown","no_source_inventory","inventory","sources","Sources","No sources supplied."))
    for r in rules:
        if not r.get("enabled",True):
            findings.append(finding("inventory","review","disabled","rule",r["id"],r.get("name",r["id"]),"Disabled in inventory."))
        elif not r.get("logic","").strip():
            findings.append(finding("duplicate_rule","unknown","no_logic","rule",r["id"],r.get("name",r["id"]),"No comparable query."))
    # Cross-reference: tell the reviewer what else is wrong with a silent rule.
    related = defaultdict(set)
    for f in findings:
        if f["status"] in ("finding", "review") and f["check"] != "silent_rule":
            if f["subject_type"] == "rule":
                related[f["subject_id"]].add(f["check"] + ":" + f["kind"])
            elif f["check"] == "source_stalled":
                for rid in f["evidence"].get("affected_rules", []):
                    related[rid].add("source_stalled:" + f["subject_id"])
    for f in findings:
        if f["check"] == "silent_rule" and f["status"] == "review":
            f["evidence"]["also_flagged"] = sorted(related.get(f["subject_id"], []))

    counts = defaultdict(lambda: defaultdict(int))
    for f in findings:
        counts[f["check"]][f["status"]] += 1
    enabled = sum(1 for r in rules if r.get("enabled", True))
    statuses=defaultdict(list)
    for f in findings:
        if f["subject_type"]=="rule":
            statuses[f["subject_id"]].append(f["status"])
        for rid in f["evidence"].get("affected_rules",[])+f["evidence"].get("rule_ids",[]):
            statuses[rid].append(f["status"])
    return {
        "rule_results":[{"id":r["id"],"name":r.get("name",r["id"]),"enabled":r.get("enabled",True),
                         "status": "disabled" if not r.get("enabled",True) else next((v for v in ("finding","unknown","review") if v in statuses[r["id"]]),"no_issue_observed")} for r in rules],
        "generated_at": iso(now), "config": cfg,
        "inventory": {"rules": len(rules), "enabled_rules": enabled,
                      "sources": len(data.get("sources", []))},
        "summary": {c: dict(v) for c, v in counts.items()},
        "findings": findings,
    }


# ---------------------------------------------------------------- output
CHECK_TITLES = [("inventory","Disabled rules"),("silent_rule", "Rules with no alert in the window"),
                ("execution", "Rules failing or skipped at execution"),
                ("source_stalled", "Log sources that stopped"),
                ("missing_field", "Fields the rules depend on"),
                ("duplicate_rule", "Possible duplicate query text")]


def render_text(rep):
    L = ["DetectionRuleAudit | inventory checks only  (as of %s)" % rep["generated_at"],
         "Rules: %(rules)d (%(enabled_rules)d enabled)   Sources: %(sources)d" % rep["inventory"],
         "Status key: FINDING = problem, REVIEW = needs a human, UNKNOWN = evidence missing (not a pass)", ""]
    for check, title in CHECK_TITLES:
        fs = [f for f in rep["findings"] if f["check"] == check]
        c = rep["summary"].get(check, {})
        L.append("== %s: %d finding, %d review, %d unknown" %
                 (title, c.get("finding", 0), c.get("review", 0), c.get("unknown", 0)))
        unk = defaultdict(int)
        for f in fs:
            if f["status"] == "unknown":
                unk[f["kind"]] += 1
                continue
            extra = ""
            if f["evidence"].get("also_flagged"):
                extra = "  [also: %s]" % ", ".join(f["evidence"]["also_flagged"])
            L.append("  %-7s %s (%s): %s%s" % (f["status"].upper(), f["name"], f["subject_id"], f["detail"], extra))
        for k, n in sorted(unk.items()):
            L.append("  UNKNOWN %d x %s" % (n, k))
        L.append("")
    return "\n".join(L)


