# Copyright (c) 2026 Ahmed Almutairi. All rights reserved.
# Licensed for limited evaluation only; see LICENSE.
"""Optional HTTPS inventory collection. No changes to remote settings."""
import json
import os
import getpass
import warnings
import ssl
import http.client
from urllib.parse import urlsplit, urlencode, urljoin
from engine import InputError

PATHS={"elastic":"/api/detection_engine/rules/_find","wazuh":"/rules",
       "splunk":"/servicesNS/-/-/saved/searches","sentinel":"/providers/Microsoft.SecurityInsights/alertRules"}


MAX_BYTES=128*1024*1024
MAX_RECORDS=100000


def collect(product,base,cafile=None,fetch=None,prompt=False):
    if product not in PATHS:
        raise InputError("Choose a specific product for --live")
    server=urlsplit(base)
    if (server.scheme!="https" or not server.hostname or server.username is not None
            or server.query or server.fragment or "\\" in base or any(ord(c)<33 for c in base)):
        raise InputError("Expected HTTPS base URL without credentials, query or fragment")
    path=server.path.rstrip("/")+PATHS[product]
    if fetch is None:
        if prompt:
            with warnings.catch_warnings():
                warnings.simplefilter("error",getpass.GetPassWarning)
                try:
                    auth=getpass.getpass("Authorization (scheme and token): ")
                except getpass.GetPassWarning:
                    raise InputError("Masked input unavailable. Use a private interactive terminal.") from None
        else:
            auth=os.environ.get("DW_AUTH","")
        if not auth or not auth.isascii() or not auth.isprintable():
            raise InputError("Set DW_AUTH to the full Authorization header value")
        ctx=ssl.create_default_context(cafile=cafile)
        remaining=MAX_BYTES
        def fetch(target):
            nonlocal remaining
            con=http.client.HTTPSConnection(server.hostname,server.port or 443,timeout=30,context=ctx)
            try:
                con.request("GET",target,headers={"Authorization":auth,"Accept":"application/json"})
                response=con.getresponse()
                if response.status!=200:
                    raise InputError("GET failed, HTTP %s. Redirects disabled."%response.status)
                limit=min(remaining,32*1024*1024)
                body=response.read(limit+1)
                remaining-=len(body)
                if len(body)>limit:
                    raise InputError("Inventory exceeds page or aggregate byte budget")
                return json.loads(body)
            finally:
                con.close()
    records=[]
    previous=None
    seen=set()
    next_target=None
    for page in range(1,10001):
        params={"elastic":{"page":page,"per_page":100},
                "wazuh":{"offset":len(records),"limit":100},
                "splunk":{"offset":len(records),"count":100,"output_mode":"json"},
                "sentinel":{"api-version":"2024-03-01"}}[product]
        target=next_target or path+"?"+urlencode(params)
        if target in seen:
            raise InputError("Pagination loop")
        seen.add(target)
        obj=fetch(target)
        if product=="sentinel":
            if not isinstance(obj["value"],list):
                raise InputError("Invalid Sentinel response")
            if len(records)+len(obj["value"])>MAX_RECORDS:
                raise InputError("Inventory exceeds record budget")
            records.extend(obj["value"])
            if not obj.get("nextLink"):
                return {"value":records}
            link=urlsplit(urljoin(base.rstrip("/") + PATHS[product],obj["nextLink"]))
            if link.scheme!="https" or link.netloc.lower()!=server.netloc.lower() or link.path!=path or link.fragment:
                raise InputError("Rejected unexpected pagination URL")
            next_target=path+"?"+link.query
            continue
        if product=="elastic":
            chunk,total=obj["data"],obj["total"]
        elif product=="wazuh":
            block=obj["data"]
            if obj.get("error") or block.get("failed_items") or block.get("total_failed_items"):
                raise InputError("Wazuh partial failure")
            chunk,total=block["affected_items"],block["total_affected_items"]
        else:
            chunk,total=obj["entry"],obj["paging"]["total"]
        total=int(total)
        if not isinstance(chunk,list) or (previous is not None and previous!=total):
            raise InputError("Invalid page or changing inventory size")
        previous=total
        if total>MAX_RECORDS or len(records)+len(chunk)>MAX_RECORDS:
            raise InputError("Inventory exceeds record budget")
        records.extend(chunk)
        if len(records)==total:
            return records
        if not chunk or len(records)>total:
            raise InputError("Page count mismatch")
    raise InputError("Exceeded pagination limit")
