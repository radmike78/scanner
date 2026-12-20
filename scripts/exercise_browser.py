"""Repeatable two-session exercise. Use only with the isolated trial profile."""
import json


def exercise(analyst, reviewer, scenarios, save):
    for page in (analyst, reviewer):
        page.locator('a[href="#campaigns"]').click()
        page.locator("#exercise summary").first.click()
    a=analyst.locator("#exerciseBody")
    b=reviewer.locator("#exerciseBody")
    for scenario in scenarios:
        a.get_by_role("button",name="Refresh trial").click()
        a.get_by_label("Exercise application").select_option(scenario)
        with analyst.expect_response("**/local/exercise") as request:
            a.get_by_role("button",name="Request trial").click()
        pending=request.value.json()["record"]
        assert pending["example"]==scenario and pending["state"]=="pending"
        assert not a.get_by_role("button",name="Approve trial and recovery").count()
        b.get_by_role("button",name="Refresh trial").click()
        approve=b.get_by_role("button",name="Approve trial and recovery")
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
        b.get_by_role("button",name="Clear this trial").click()
        b.get_by_text("No request waiting.",exact=False).wait_for()
