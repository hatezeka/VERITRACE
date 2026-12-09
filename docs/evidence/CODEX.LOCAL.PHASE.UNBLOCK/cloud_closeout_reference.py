"""Run the pinned SOC, CTI and BCBCTI reference checks on the Cloud closeout candidate."""

import sys

import component_qa as reference

reference.fixture.CHECKOUT = reference.fixture.CHECKOUT.with_name("veritrace-cloud-closeout")
reference.HERE = reference.HERE / "CLOUD_PHASES_CLOSEOUT" / (sys.argv[1] if len(sys.argv) > 1 else "qualified")
sys.argv = [sys.argv[0], "reference"]
raise SystemExit(reference.main())
