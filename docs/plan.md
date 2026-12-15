# Plan

Hand-written: `projecthub shells generate --plan` does not yet handle an untiered project. The order of work is the milestones of [ROADMAP.md](../ROADMAP.md) section 2; the project is listed in section 3 of the workspace's `PORTFOLIO.md`, untiered and unsequenced.

- Depends on `bgpspy` (route dumps, RPKI states, RPSL), with `namespy` (reverse DNS) and `registrata` (RDAP) as extras.
- Data is downloaded by the user and never shipped.
