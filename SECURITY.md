# Security Policy

## Authorised use only

`graphql-audit` sends probing GraphQL queries (introspection, deeply nested
queries, batched operations, near-miss field names, unauthenticated requests
to account-looking fields). Only run it against endpoints you own or are
explicitly authorised to test — for example your own staging environment, or
a target covered by a bug-bounty program's scope and rules.

Do not use it against third-party systems without permission. Unauthorised
testing may be illegal in your jurisdiction.

## Reporting a vulnerability in this tool

If you find a security issue in `graphql-audit` itself, please open a GitHub
issue with a description and reproduction steps, or contact the maintainer
privately if the issue is sensitive. Please do not include real credentials
or data from third-party systems in reports.

## Notes on handling output

Reports intentionally avoid reproducing values returned by protected fields
(only field names and returned keys are shown). Treat JSON reports as
sensitive anyway: they describe an endpoint's weaknesses.
