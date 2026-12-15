# Security policy

boundkeep is a guardrail: a way around it is a security bug even when nothing else on the machine is affected. Thank you for reporting one privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Please do not open a public issue, pull request or discussion for it.

Include, as far as you can:

- the boundkeep version (`boundkeep --version`), the Claude Code version, the platform and the shell tool;
- the policy in use (the shipped `policies/default.yaml`, `strict.yaml`, or your own);
- the tool call or command, and what boundkeep answered (`boundkeep explain` prints how it reads and judges a call);
- what you expected instead, and why it matters.

Please use inert payloads (`echo`, made-up files) in proofs of concept, and do not include real secrets or real audit logs.

## What to expect

- An acknowledgement within 7 days, and a first assessment (confirmed or not, severity) within 30 days.
- A fix in a release, with credit in the changelog if you want it, before the details are published.
- If a report is not accepted, the reason.

## Scope

In scope, for the shipped policies:

- a tool call that the default policy should deny or ask about being allowed, or a deny turning into an ask without a documented reason;
- the gate failing open: an error, timeout or malformed input that ends in allow;
- secrets or file contents leaving the machine (LLM requests) or reaching the audit log unredacted, beyond what `docs/privacy.md` describes;
- the web viewer (`boundkeep web`) answering another origin, another host name or a request without its session;
- the web console (`boundkeep web --control`) approving a call or changing the policy without the code typed into its terminal, or staying unlocked after something that `docs/web.md` says locks it;
- another local user being able to talk to the daemon's pipe or socket.

Out of scope:

- risks that `docs/threat-model.md` lists as accepted residuals;
- anything that needs code already running as your user, which can read `~/.boundkeep/` and edit your settings directly;
- strong isolation: boundkeep is not a sandbox.

## Supported versions

Security fixes go to the latest 0.x release.
