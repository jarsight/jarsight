# License of data/secrets-gitleaks.json

`data/secrets-gitleaks.json` is derived from the default configuration of
[gitleaks](https://github.com/gitleaks/gitleaks) v8.30.1
(`config/gitleaks.toml`), Copyright (c) 2019 Zachary Rice, licensed under the
MIT License, reproduced below.

Changes made by Jarsight:

- only rules whose secret starts with a fixed prefix of at least three
  characters are kept; rules that recognize a secret by a nearby keyword,
  rules that duplicate one of Jarsight's own rules, rules with allowlists
  the scan cannot apply and file name rules are dropped;
- the capture group of the secret is named `secret`, and literal prefixes
  are extracted as anchors;
- rule IDs are prefixed with `gl-`; titles are derived from the
  descriptions, a sentence about revoking the credential is added to them,
  and severities are assigned by Jarsight.

The file is regenerated with `go run ./tools/update-secrets`. Reports
that contain a finding of one of these rules credit gitleaks.

## MIT License

MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
