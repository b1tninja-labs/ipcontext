"""Azure's published ranges, the Public cloud's Service Tags: ``ServiceTags_Public_YYYYMMDD.json``.

Microsoft serves it from ``download.microsoft.com`` behind a download page; the file name changes every
week, so ``ipcontext.update`` reads the page to find it (see ``update.discover_link``).

``{"values": [{"name": "Storage.WestEurope", "properties": {"region", "systemService", "addressPrefixes"}}]}``;
other members (``changeNumber``, ``cloud``, ``platform``, ``networkFeatures``) are ignored. One entry per
service tag, and a prefix appears under many tags (34,843 of 66,604 under more than one), so they are merged
into one record carrying every service and region it was listed under.

* The service is ``systemService``. 82 of 3,398 tags have none: ``AzureCloud`` and its 79 regional forms, and
  ``AzureFrontDoor.Frontend`` and ``.Backend``. Those are named by the part of the tag before the first dot.
  ``AzureCloud`` is the umbrella tag (16,095 prefixes are in it and in nothing else), which the join drops when
  something more specific matched.
* The region is the ``region`` field as given. It is Azure's own code (``brazilse``, ``chilec``) and 508 tags
  have a name suffix that disagrees with it, so it is never derived from the name. A tag with no region says none.

A bad entry is skipped. A document that is not this shape, or that yields no prefix, raises ``ValueError``, so a
failed download does not replace the stored ranges with nothing. The ranges say who publishes a prefix, not who
is using an address in it.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ipcontext.records import Record
from ipcontext.sources import _published as p


def parse(data: bytes) -> Iterator[Record]:
    document = p.load(data, "Azure service tags")
    values = document.get("values") if isinstance(document, dict) else None
    if not isinstance(values, list):
        raise ValueError('Azure service tags JSON has no "values" list')
    table: p.Merged = {}
    for entry in values:
        found = _entry(entry)
        if found is None:
            continue
        service, region, prefixes = found
        for prefix in prefixes:
            p.add(table, p.network_of(prefix), service, region)
    yield from p.records(table, "Azure service tags JSON")


def _entry(entry: Any) -> tuple[set[str], set[str], list[Any]] | None:
    if not isinstance(entry, dict):
        return None
    properties = entry.get("properties")
    if not isinstance(properties, dict) or not isinstance(properties.get("addressPrefixes"), list):
        return None
    service = p.text(properties.get("systemService"))
    name = entry.get("name")
    if not service and isinstance(name, str) and name:
        service = p.text(name.partition(".")[0])
    if not service:
        return None
    return service, p.text(properties.get("region")), properties["addressPrefixes"]
