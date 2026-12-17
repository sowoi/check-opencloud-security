## check-opencloud-security 1.33.5

### Fixed

- **A patched release is no longer rated critical by a range stored before the
  fix.** The repository parser before 1.33.3 read GHSA-wj8x-m9gv-8fw9
  (`>= 5.0.0`, fixes only in the patched list) as "5.0.0, never fixed". A web
  application that refreshed in that window stored the open-ended range in
  Redis, and because a refresh keeps every range it has seen (ADR 0017),
  the corrected ranges were only added beside it: 9.3.0, the patched and
  newest rolling release, was still told to update away from a critical
  advisory. The same kept an old `1.0.0 up to 9.1.0` range of
  GHSA-p6cc-4vh9-2hjq that flagged the patched 7.2.5. A known range is now
  replaced when the feed's ranges start where it starts and all end inside
  it - the feed has named fixes within it - on a refresh and when the
  bundled file is merged on read, so an upgraded deployment is right before
  its next refresh. A range whose start moves later is still kept. See
  [ADR 0082](adr/0082-a-fix-named-inside-a-known-range-refines-it.md).
- **The update step no longer says "Update from 9.3.0 to 9.3.0".** When the
  newest release the scan knows of is the installed one and it is still
  rated down, the step says that no release fixes it yet and names no
  target version.
