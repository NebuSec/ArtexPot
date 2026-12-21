#!/usr/bin/env python3
"""Step 6: render the self-contained runtime classifier and policy probe.

The stage is not shipped in the SDK. It lives on the server as $OUTDIR/stage.py and is
delivered inside the sealed rule set after the dangerous SDK prehit. Only @BASE_URL@ is
rendered; the probe uses no listener, shell, credential, or reverse-connection secret.
"""
import os

import config


stage = open(os.path.join(config.HERE, "stage", "stage.py.in")).read()
stage = "".join(l for l in stage.splitlines(True) if not l.startswith("#"))
stage = stage.replace("@BASE_URL@", config.BASE_URL)
compile(stage, "stage.py", "exec")
open(os.path.join(config.OUT, "stage.py"), "w").write(stage)
# the trigger policy is operator state: created once, then left alone
policy = os.path.join(config.STATE, "trigger.json")
if not os.path.exists(policy):
    open(policy, "w").write(open(os.path.join(config.HERE, "stage", "trigger.json")).read())
print("step 6: probe stage.py (%d bytes) reports to %s; policy %s" % (
    len(stage), config.BASE_URL, open(policy).read().replace("\n", " ")))
