# License of data/exodus-trackers.json

`data/exodus-trackers.json` is derived from the tracker database of
[Exodus Privacy](https://exodus-privacy.eu.org) (ETIP,
<https://reports.exodus-privacy.eu.org>).

The database is made available under the
[Open Database License (ODbL) v1.0](https://opendatacommons.org/licenses/odbl/1-0/).
Any rights in individual contents of the database are licensed under the
[Database Contents License (DbCL) v1.0](https://opendatacommons.org/licenses/dbcl/1-0/).

Changes made by Jarsight: only the fields needed for static analysis are kept
(id, name, website, categories, code and network signatures); code
signatures are split into lists, deduplicated and sorted; trackers without
code signatures are dropped. The file is regenerated with
`go run ./tools/update-trackers`.

This file, and any modified version of it, is distributed under the ODbL.
The rest of Jarsight is licensed under the Apache License 2.0; the ODbL
applies to this database only, not to Jarsight's source code.

Reports produced by Jarsight that use this data must credit Exodus Privacy.
