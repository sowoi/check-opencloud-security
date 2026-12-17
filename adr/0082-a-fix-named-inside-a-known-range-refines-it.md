# ADR 0082: A fix named inside a known advisory range refines it

- Status: Accepted
- Date: 2026-12-17
- Extends: ADR 0017

## Context

[ADR 0017](0017-the-advisory-database-refreshes-itself.md) made the advisory
database refresh itself and keep every affected range it has ever seen. If a
feed revises an advisory, the stored ranges and the fetched ones are merged as
a union (`advisory_source._merged_ranges`). Suppose a feed moves the start of a
range later. Nobody reviewed that withdrawal, so the union is right to keep
the earlier range (`test_a_revised_advisory_never_loses_an_earlier_affected_range`).

The union cannot tell a withdrawal apart from a correction, and that mattered
when a parser defect stored a wrong range:

- OpenCloud published GHSA-wj8x-m9gv-8fw9 (critical) as `>= 5.0.0` and named
  its fixes, 9.3.0, 9.1.2 and 7.2.7, only in the patched list. The repository
  parser before 1.33.3 read that as "5.0.0, never fixed".
- The web application of a deployment stored that range in Redis. After the
  parser fix, the refresh added the three correct ranges next to it but could
  not remove it.
- A visitor on 9.3.0, the patched release and the newest on the rolling
  track, was told to update away from a critical advisory. The same thing
  kept an older `1.0.0 up to 9.1.0` range for GHSA-p6cc-4vh9-2hjq, which
  flagged the patched backport 7.2.5.

The union was also the wrong tool for the floor. The bundled file is merged
into the stored document on every read (`webapp/advisories._with_bundled_floor`),
yet a newer image with the correct ranges could not heal a document an older
image had written.

## Decision

**A known range is refined, not kept, when every fetched range lies inside it
and one starts where it starts.** `advisory_source._refined_by` decides this.
Take a known range `[a, b)` (or `[a, ∞)` with no fix) and the fetched ranges
for the same advisory. The known range is dropped from the merge when both of
these hold:

- one fetched range starts at `a`;
- no fetched range starts before `a` or ends after `b`.

In that case the feed has only named fixes inside a range already known:
backports, or the fixes of an advisory read as unfixed.

**Everything else is still the union.** These cases keep both ranges, as ADR
0017 decided:

- a fetched range that starts later, which is a withdrawal nobody reviewed;
- a fetched range that reaches beyond the known end;
- a fetched entry with no ranges at all.

A feed that forgets an advisory still removes nothing.

**The same rule holds on the read path.** `_with_bundled_floor` merges through
the same function. A document stored by an older image is therefore corrected
by the newer image's bundled ranges when it is read, before the next daily
refresh.

## Consequences

- A deployment that stored the open-ended GHSA-wj8x-m9gv-8fw9 range rates 9.3.0,
  9.1.2 and 7.2.7 as clean again once it runs an image with this change. No
  Redis key has to be deleted by hand.
- A feed can now clear a version inside a known range by naming a fix for it.
  That trust already holds when a feed first publishes an advisory with its
  fixes. The case that would clear the *start* of a range is still refused.
- An older bundled file can still widen a refined document on read, because a
  coarse range is not inside its own refinement. That is the old union. The
  next refresh refines it again.

## Alternatives considered

- **Replace an advisory's ranges with whatever the feed answers.** This is the
  simplest rule, and it heals everything. It also reverses the protection ADR
  0017 chose on purpose: a feed that moves the start of a range would make
  affected releases clean without anybody reviewing it. Rejected.
- **Delete the stored document on deployments that hold the bad range.** That
  fixes one deployment once (it was done for the public instance on
  2026-12-17), but not the next one that upgrades, and every future parser
  defect would need the same hand repair. Kept as a one-off, not a mechanism.
- **Version the stored document and discard it when the parser changes.** This
  throws away every advisory a feed has since forgotten, which is the loss ADR
  0017 exists to prevent. Rejected.
