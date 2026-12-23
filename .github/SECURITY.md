# Security Policy

CrumbEatr holds tokens and ICP that belong to its users, so we take security reports seriously and we are grateful for every one of them.

## Reporting a Vulnerability

Please don't report security problems in public. That means no GitHub issue, no pull request and no post on CrumbEatr.

Report them privately through GitHub: open the **Security** tab of this repository and press **Report a vulnerability**.

A good report has:

- what the problem is and what someone could do with it,
- where it is: the file and method, or the page of the app,
- how to reproduce it, ideally on a local copy (see the [local development guide](../docs/LOCAL_DEVELOPMENT.md)),
- the commit you looked at,
- how you would like to be credited.

## While You Research

- Work on a local copy or with your own accounts. Don't read, change or move what belongs to other users.
- Don't run anything against the production canister that could damage it, slow it down or use up its cycles.
- Give us the time to fix the problem before you tell anyone else about it.

## What Happens Next

We confirm that we got your report as soon as we can, and we keep you informed while we work on it.

Please keep the details to yourself until the fix is live. After that we are happy to credit you, if you want that.

## Scope

In scope is everything in this repository: the main canister (`src/backend`), the storage canister (`src/bucket`), the website (`src/frontend`), and the build, release and CI scripts.

Out of scope are the Internet Computer itself, Internet Identity and the libraries we depend on. Please report those to their own projects. Do tell us if a problem there affects CrumbEatr.

Only the version that runs in production and the current `main` branch get security fixes.
