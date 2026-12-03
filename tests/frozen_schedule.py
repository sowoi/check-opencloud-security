"""The release schedule the test suite judges the fake instance against.

The bundled schedule refreshes itself daily (ADR 0016), so a test that reads
it rates the fake's stock 7.2.3 by whatever OpenCloud released this month:
when 9.1 replaced 7.2 on the production track, every "healthy instance" test
turned CRITICAL overnight. Tests pin this frozen copy instead - in-process
through ``ScannerSettings(release_schedule=FROZEN_SCHEDULE)``, in a subprocess
through ``COS_SCANNER_RELEASE_SCHEDULE``. Tests about the bundled file itself
keep reading ``RELEASE_SCHEDULE_FILE``.
"""

from __future__ import annotations

from pathlib import Path

from opencloud_local_scan.versions import load_release_schedule

FROZEN_SCHEDULE_FILE = Path(__file__).with_name("frozen_release_schedule.json")
FROZEN_SCHEDULE = load_release_schedule(FROZEN_SCHEDULE_FILE)

#: Environment for a subprocess run of the plugin or the scanner CLI.
FROZEN_SCHEDULE_ENV = {"COS_SCANNER_RELEASE_SCHEDULE": str(FROZEN_SCHEDULE_FILE)}
