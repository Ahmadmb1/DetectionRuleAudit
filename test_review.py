# Copyright (c) 2026 Ahmed Almutairi. All rights reserved.
# Licensed for limited evaluation only; see LICENSE.
import unittest
from unittest.mock import patch,MagicMock
import getpass
from adapters import convert,enrich
from engine import InputError,normalize_logic,parse_ts,run
from collect import collect

class Review(unittest.TestCase):
    def setUp(self):
        self.d,self.p,self.w=convert({"value":[{"kind":"Scheduled","name":"r1","id":"/scope/alertRules/r1","properties":{"enabled":True,"displayName":"Activity"}}]})
        self.a={"rule_id":"external","timestamp":"2026-10-01"}
        self.start="2026-01-01"

    def test_unknown_alert(self):
        result=enrich(self.d,self.p,self.w,[self.a],self.start)
        self.assertEqual(result["alerts"]["withheld_history_start"],self.start)
        self.assertEqual(self.d["alerts"],[])

    def test_excluded(self):
        result=enrich(self.d,self.p,self.w,[self.a],self.start,{"out_of_scope_rule_ids":["external"]})
        self.assertEqual(result["alerts"]["excluded"],1)
        self.assertEqual(run(self.d,parse_ts("2026-12-18"))["summary"]["silent_rule"],{"review":1})

    def test_protected(self):
        with self.assertRaises(InputError):
            enrich(self.d,self.p,self.w,extra={"out_of_scope_rule_ids":["r1"]})

    def test_sentinel(self):
        result=enrich(self.d,self.p,self.w,[dict(self.a,rule_id="/scope/alertRules/r1")],self.start)
        self.assertEqual(result["alerts"]["matched"],1)
        self.assertEqual(self.d["alerts"][0]["rule_id"],"r1")

    def test_no_guess(self):
        result=enrich(self.d,self.p,self.w,[dict(self.a,rule_id="Activity"),dict(self.a,rule_id="/another/alertRules/r1")],self.start)
        self.assertEqual(result["alerts"]["unmatched"],2)

    def test_execution(self):
        result=enrich(self.d,self.p,self.w,[],self.start,{"executions":[self.a]})
        self.assertEqual(result["executions"]["unmatched"],1)
        self.assertEqual(self.d["meta"]["alert_history_start"],self.start)

    def test_kql(self):
        self.assertEqual(normalize_logic('T  // note\n | where x == "a  b"',False,"kql"),'T | where x == "a  b"')

    def test_url(self):
        self.assertEqual(normalize_logic('T  "https://a" // note',False,"kql"),'T "https://a"')

    def test_quote_case(self):
        self.assertNotEqual(normalize_logic('x = "ABC"',True),normalize_logic('x = "abc"',True))

    def test_budget(self):
        with patch("collect.MAX_RECORDS",1),self.assertRaises(InputError):
            collect("elastic","https://example.invalid",fetch=lambda t:{"data":[{}],"total":2})

    def test_bytes(self):
        con=MagicMock()
        con.getresponse.return_value.status=200
        con.getresponse.return_value.read.side_effect=lambda n:b'x'*n
        with patch("collect.MAX_BYTES",8),patch("collect.http.client.HTTPSConnection",return_value=con),patch("collect.getpass.getpass",return_value="Bearer example"),self.assertRaisesRegex(InputError,"byte budget"):
            collect("elastic","https://example.invalid",prompt=True)
        con.getresponse.return_value.read.assert_called_once_with(9)

    def test_no_echo(self):
        with patch("collect.getpass.getpass",side_effect=getpass.GetPassWarning),self.assertRaises(InputError):
            collect("elastic","https://example.invalid",prompt=True)
