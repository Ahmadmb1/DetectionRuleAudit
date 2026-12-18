# Copyright (c) 2026 Ahmed Almutairi. All rights reserved.
# Licensed for limited evaluation only; see LICENSE.
import copy
import unittest
from pathlib import Path
from adapters import convert,read,enrich,import_alerts
from engine import run,parse_ts,InputError
from collect import collect

NOW=parse_ts("2026-12-18T00:00:00Z")
EX=Path(__file__).parent/"examples"
BASE="https://example.invalid"


class Imports(unittest.TestCase):
    def test_elastic(self):
        d,p,w=convert(read(EX/"elastic.ndjson"))
        enrich(d,p,w,read(EX/"elastic-alerts.json"),None,read(EX/"evidence.json"))
        rep=run(d,NOW)
        self.assertEqual(rep["inventory"]["rules"],2)
        self.assertEqual(rep["summary"]["execution"]["finding"],1)
        self.assertNotIn("silent_rule",rep["summary"])
        self.assertTrue(w)

    def test_elastic_partial(self):
        row={"rule_id":"one","enabled":True,"execution_summary":{"last_execution":{"date":"2026-12-17","status":"partial failure"}}}
        d,p,w=convert({"total":2,"data":[row]})
        self.assertTrue(w)
        self.assertEqual(run(d,NOW)["summary"]["execution"]["finding"],1)

    def test_sentinel(self):
        d,p,w=convert(read(EX/"sentinel.json"))
        enrich(d,p,w,read(EX/"alerts.csv"))
        self.assertEqual(d["rules"][0]["language"],"kql")
        self.assertNotIn("silent_rule",run(d,NOW)["summary"])

    def test_wazuh(self):
        d,p,w=convert(read(EX/"wazuh.json"))
        enrich(d,p,w,read(EX/"wazuh-alerts.ndjson"),"2026-01-01")
        self.assertEqual([f["subject_id"] for f in run(d,NOW)["findings"] if f["kind"]=="silent"],["102"])

    def test_splunk(self):
        d,p,w=convert(read(EX/"splunk.csv"))
        self.assertEqual(run(d,NOW)["inventory"]["enabled_rules"],1)
        self.assertEqual(p,"splunk")

    def test_splunk_rest(self):
        d,p,w=convert({"entry":[{"name":"a","id":"scope/a","content":{"search":"a","disabled":"0"}}]})
        self.assertEqual(d["rules"][0]["id"],"scope/a")

    def test_incomplete_alerts(self):
        with self.assertRaises(InputError):
            import_alerts({"hits":{"total":10,"hits":[]}},"elastic")

    def test_wrong_id(self):
        d,p,w=convert(read(EX/"wazuh.json"))
        enrich(d,p,w,read(EX/"alerts.csv"),"2026-01-01")
        self.assertNotIn("alert_history_start",d["meta"])

    def test_empty_history(self):
        with self.assertRaises(InputError):
            enrich({"rules":[]},"normalized",[],history="2026-01-01")

    def test_wazuh_error(self):
        with self.assertRaises(InputError):
            convert({"error":1},"wazuh")

    def test_invalid_flag(self):
        with self.assertRaises(InputError):
            convert([{"rule_id":"a","enabled":"unknown"}])

    def test_duplicates(self):
        d={"rules":[{"id":"1","logic":'x = "a  b"'},{"id":"2","logic":'x = "a b"'}]}
        self.assertNotIn("duplicate_rule",run(d,NOW)["summary"])

    def test_maintenance(self):
        d=read(EX/"sample_input.json")
        d["sources"][2]["maintenance"][0]["end"]="2026-12-19"
        self.assertEqual(run(d,NOW)["summary"]["source_stalled"]["review"],1)

    def test_invalid_times(self):
        with self.assertRaises(InputError):
            run({"rules":[{"id":"1","created_at":"2027-01-01"}]},NOW)

    def test_distributed(self):
        d={"rules":[{"id":"x","source_ids":["a","b"],"fields_by_source":{"a":["u"],"b":["v"]}}],
           "sources":[{"id":s,"last_event_at":"2026-12-17T19:00Z"} for s in "ab"],
           "fields":[{"source_id":s,"field":f,"last_seen_at":"2026-12-17"} for s,f in zip("ab","uv")]}
        self.assertNotIn("missing_field",run(d,NOW)["summary"])
        d["rules"][0]["fields_by_source"]["a"].append("v")
        self.assertEqual(run(d,NOW)["summary"]["missing_field"],{"unknown":1})

    def test_bad_values(self):
        with self.assertRaises(InputError):
            run({"rules":[{"id":"1","enabled":"false"}]},NOW)
        with self.assertRaises(InputError):
            run({"rules":[{"id":"1"}]},NOW,silent_days=-1)

    def test_unknown_status(self):
        d=read(EX/"sample_input.json")
        d["executions"][0]["status"]="other"
        self.assertTrue(any(f["kind"]=="unknown_status" for f in run(d,NOW)["findings"]))

    def test_missing_source(self):
        d=read(EX/"sample_input.json")
        del d["sources"]
        self.assertEqual(run(d,NOW)["summary"]["source_stalled"]["unknown"],2)


class Transport(unittest.TestCase):
    def test_pages(self):
        for product in ("elastic","wazuh","splunk","sentinel"):
            with self.subTest(product=product):
                urls=[]
                def fetch(path):
                    urls.append(path)
                    n=len(urls)
                    rows=[{"id":n}]
                    if product=="sentinel":
                        return {"value":rows, "nextLink": BASE+path.split("?")[0]+"?next=2" if n==1 else None}
                    if product=="elastic":
                        return {"data":rows,"total":2}
                    if product=="splunk":
                        return {"entry":rows,"paging":{"total":2}}
                    return {"data":{"affected_items":rows,"total_affected_items":2}}
                result=collect(product,BASE,fetch=fetch)
                self.assertEqual(len(urls),2)
                self.assertEqual(result["value"] if product=="sentinel" else result,[{"id":1},{"id":2}])

    def test_untrusted_link(self):
        with self.assertRaises(InputError):
            collect("sentinel",BASE,fetch=lambda p:{"value":[],"nextLink":"https://other.invalid/next"})

    def test_not_https(self):
        with self.assertRaises(InputError):
            collect("elastic","http://localhost",fetch=lambda p:None)

    def test_missing_page(self):
        with self.assertRaises(InputError):
            collect("elastic",BASE,fetch=lambda p:{"total":8,"data":[]})
