# License of data/retire-jslibs.json

`data/retire-jslibs.json` is derived from the vulnerability repository of
[Retire.js](https://github.com/RetireJS/retire.js)
(`repository/jsrepository-master.json`), Copyright 2018 Erlend Oftedal,
licensed under the
[Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0),
the same license as Jarsight (see `LICENSE` at the root of this repository).

Changes made by Jarsight:

- only the file name and file content patterns, the npm package name, and
  the vulnerable version ranges, identifiers, severity, summary, CWE and up
  to three HTTPS references of each vulnerability are kept;
- patterns that Go's regular expressions cannot compile (look-arounds,
  back-references) are dropped, as are vulnerabilities without an
  identifier and Retire.js's example entries;
- severities are upper-cased and libraries are sorted by name.

The file is regenerated with `go run ./tools/update-jslibs`. Reports
produced by Jarsight that use this data credit Retire.js.
