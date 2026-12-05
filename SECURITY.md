# Security policy

Jarsight parses untrusted input: APKs that may have been crafted to attack
the tools that analyze them. Reports of security problems in Jarsight itself
are very welcome.

## Reporting a vulnerability

**Please do not open a public issue.** Report it privately through GitHub's
private vulnerability reporting: on the repository page, open the
**Security** tab and choose **Report a vulnerability**.

Please include:

- the Jarsight version (`jarsight version`) and platform;
- what an attacker can achieve, and under which conditions;
- steps to reproduce. If a malicious APK is needed, describe how to build it
  or attach a minimal synthetic one; do not send real third-party apps.

Jarsight is maintained by volunteers. We aim to acknowledge reports within
7 days and to agree on a disclosure date with you, normally within 90 days of
the report. Reporters are credited in the advisory unless they prefer
otherwise.

## Scope

In scope, for example:

- a crafted APK that crashes Jarsight, makes it hang, or exhausts memory or
  disk despite its limits;
- a crafted APK that injects terminal escape sequences or otherwise tampers
  with the reports;
- a crafted APK that makes Jarsight read or write files outside what it
  should, or make network requests it should not;
- secrets, or information about the scanned app, leaking to the network or
  into reports unredacted;
- flaws in the vulnerability lookup or its cache that could hide
  vulnerabilities or inject false ones.

Out of scope, please report as normal issues:

- detections Jarsight misses (false negatives) or reports wrongly (false
  positives);
- vulnerabilities in apps analyzed with Jarsight: report those to the app's
  developer;
- vulnerabilities in third-party services or databases Jarsight uses (OSV.dev,
  Exodus Privacy...): report them to those projects.

## Supported versions

Until version 1.0, only the latest release receives security fixes.
