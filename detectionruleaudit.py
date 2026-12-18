# Copyright (c) 2026 Ahmed Almutairi. All rights reserved.
# Licensed for limited evaluation only; see LICENSE.
"""DetectionRuleAudit offline CLI, Python 3.9+."""
import argparse
import http.client
from collect import collect
import json
import sys
from pathlib import Path
from adapters import PRODUCTS,convert,read,enrich
from engine import InputError,parse_ts,render_text,run


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--live",help="HTTPS base URL to read inventory instead of a file")
    p.add_argument("--prompt-auth",action="store_true",help="Prompt for authorization instead of DW_AUTH")
    p.add_argument("--ca",help="CA bundle for live HTTPS")
    p.add_argument("input",nargs="?",help="Rule inventory file")
    p.add_argument("--product",choices=("auto",)+PRODUCTS,default="auto")
    p.add_argument("--alerts",help="Wazuh/Elastic alerts or rule_id,timestamp records")
    p.add_argument("--history-start",help="Assert COMPLETE alert history from this UTC time through --now")
    p.add_argument("--evidence",help="Optional JSON sources, fields, executions and dependencies")
    p.add_argument("--format",choices=("json","text"),default="text")
    p.add_argument("--output")
    p.add_argument("--now",help="As-of time, use snapshot capture time for historical exports")
    for opt in ["silent-days","exec-days","field-days"]:
        p.add_argument("--"+opt,type=int)
    p.add_argument("--default-gap-hours",type=float)
    p.add_argument("--ignore-case",action="store_true")
    p.add_argument("--fail-on-findings",action="store_true")
    a=p.parse_args(argv)
    try:
        if bool(a.input)==bool(a.live) or ((a.ca or a.prompt_auth) and not a.live):
            raise InputError("Choose one input file or --live; --ca is for HTTPS only")
        if a.output and any(Path(a.output).resolve()==Path(x).resolve() for x in (a.input,a.alerts,a.evidence,a.ca) if x):
            raise InputError("Output must differ from all input files")
        data,product,warnings=convert(collect(a.product,a.live,a.ca,prompt=a.prompt_auth) if a.live else read(a.input),a.product)
        joins=enrich(data,product,warnings,read(a.alerts) if a.alerts else None,a.history_start,read(a.evidence) if a.evidence else None)
        rep=run(data,parse_ts(a.now or data.get("meta",{}).get("generated_at")),
                silent_days=a.silent_days,exec_days=a.exec_days,field_days=a.field_days,
                default_gap_hours=a.default_gap_hours,ignore_case=a.ignore_case)
        rep.update(joins=joins,mode="https-inventory" if a.live else "file",product=product,warnings=warnings,scope="Imported evidence only. No live detection test.")
        out=json.dumps(rep,indent=2,ensure_ascii=False) if a.format=="json" else (
            "Product: "+product+" | "+rep["scope"]+"\n"+"".join("NOTE: "+w+"\n" for w in warnings)+render_text(rep))
        if a.output:
            Path(a.output).write_text(out+"\n",encoding="utf-8")
        else:
            print(out)
        return int(a.fail_on_findings and any(x["status"]=="finding" for x in rep["findings"]))
    except (EOFError,http.client.HTTPException,InputError,OSError,ValueError,KeyError,TypeError,AttributeError,OverflowError) as e:
        print("ERROR: invalid input or file operation:",e,file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
