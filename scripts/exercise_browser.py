"""Repeatable two-session exercise. Use only with the isolated trial profile."""
import json


def exercise(analyst, reviewer, scenarios, save):
    for page in (analyst, reviewer):
        page.get_by_role('link', name='Remediation', exact=True).click()
        page.locator("#exercise summary").first.click()
    a=analyst.locator("#exerciseBody")
    b=reviewer.locator("#exerciseBody")
    for scenario in scenarios:
        approval="Approve candidate build" if scenario=="build" else "Approve dependency resolution" if scenario=="resolve" else "Approve trial and recovery"
        a.get_by_role("button",name="Refresh trial").click()
        a.get_by_label("Exercise application").select_option(scenario)
        with analyst.expect_response("**/local/exercise") as request:
            a.get_by_role("button",name="Request trial").click()
        pending=request.value.json()["record"]
        assert pending["example"]==scenario and pending["state"]=="pending"
        assert not a.get_by_role("button",name=approval).count()
        b.get_by_role("button",name="Refresh trial").click()
        approve=b.get_by_role("button",name=approval)
        approve.wait_for()
        save(scenario, "approval",reviewer,None)
        with reviewer.expect_response("**/local/exercise") as accepted:
            approve.click()
        assert accepted.value.json()["record"]["state"]=="running"
        save(scenario,"running",reviewer,None)
        b.get_by_role("button",name="Clear this trial").wait_for(timeout=260000)
        with reviewer.expect_download() as export:
            b.get_by_text("Evidence and worker identity").click()
            b.get_by_text("Download signed record").click()
        envelope=json.loads(export.value.path().read_bytes())
        b.get_by_text("Evidence and worker identity").click()
        with reviewer.expect_response("**/local/exercise") as answer:
            b.get_by_role("button",name="Refresh trial").click()
        result=answer.value.json()
        assert result["evidence"]==envelope
        record=result["record"]
        assert record["ticket"]==pending["ticket"]
        expected="quarantined" if "regression" in scenario else "held"
        print(scenario, record["state"],flush=True)
        b.get_by_role("button",name="Clear this trial").wait_for()
        save(scenario,"result",reviewer,result)
        assert record["state"]==expected
        if scenario=="build":
            import base64
            raw=json.loads(base64.b64decode(record["output"],validate=True))
            assert raw["ticket"]==pending["ticket"]
            assert raw["build_sha256"]==pending["build_sha256"]
            assert record["build"]==pending["build"] and raw["files"]>0
            assert raw["manifest"]!=pending["build"]["base_manifest"]
            b.get_by_text("Image built · Validation pending").wait_for()
            assert set(raw["observed"])==set(record["project"]["targets"])
            assert len(raw["components_sha256"])==64
            b.get_by_text("target versions found in the application layer",exact=False).click()
            b.get_by_text("This check excludes the base image.",exact=False).wait_for()
            save(scenario,"components",reviewer,None)
        if scenario=="resolve":
            import base64
            import hashlib
            raw=json.loads(base64.b64decode(record["output"],validate=True))
            assert raw["job_sha256"]==pending["project"]["job_sha256"]
            if raw["tool"]=="Maven":
                assert set(raw["modules"])==set(record["project"]["modules"])
            else:
                with reviewer.expect_download() as download:
                    b.get_by_text("Save candidate lock").click()
                assert hashlib.sha256(download.value.path().read_bytes()).hexdigest()==raw["lock_sha256"]
        b.get_by_role("button",name="Clear this trial").click()
        b.get_by_text("No request waiting.",exact=False).wait_for()
