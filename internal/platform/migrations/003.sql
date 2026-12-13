ALTER TABLE krino.members DROP CONSTRAINT members_kind_check;
ALTER TABLE krino.members ADD CONSTRAINT members_kind_check CHECK(kind IN ('manager','worker','reader','console'));

-- One immutable event stream per tenant and normalized assessment digest.
-- A new job containing identical evidence must not reset review history.
CREATE TABLE krino.review_events (
 tenant text NOT NULL DEFAULT krino.scope(),
 digest bytea NOT NULL CHECK(octet_length(digest)=32),
 revision int NOT NULL CHECK(revision BETWEEN 1 AND 4096),
 job uuid NOT NULL,
 payload bytea NOT NULL CHECK(octet_length(payload) BETWEEN 1 AND 4096),
 PRIMARY KEY(tenant,digest,revision),
 FOREIGN KEY(tenant,job) REFERENCES krino.assessments(tenant,job)
);
ALTER TABLE krino.review_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.review_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.review_events USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());

CREATE FUNCTION krino.review_input(target uuid) RETURNS TABLE(fmt text,source bytea,digest bytea,gaps int,findings int)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['console']);
 RETURN QUERY SELECT j.format,j.input,a.digest,a.gaps,a.findings
 FROM krino.jobs j JOIN krino.assessments a ON a.job=j.id WHERE j.id=target;
END $$;

CREATE FUNCTION krino.review_since(target uuid,expected bytea,cursor_rev int)
RETURNS TABLE(seq int,entry bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['console']);
 IF NOT EXISTS(SELECT FROM krino.assessments WHERE job=target AND digest=expected) THEN RAISE EXCEPTION 'assessment unavailable'; END IF;
 RETURN QUERY SELECT revision,payload FROM krino.review_events WHERE digest=expected AND revision>=greatest(1,cursor_rev) ORDER BY revision;
END $$;

CREATE FUNCTION krino.append_review(target uuid,expected bytea,cursor_rev int,entry bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['console']);
 IF NOT EXISTS(SELECT FROM krino.assessments WHERE job=target AND digest=expected) THEN RAISE EXCEPTION 'assessment unavailable'; END IF;
 PERFORM pg_advisory_xact_lock(118013,hashtext(krino.scope()||encode(expected,'hex')));
 IF cursor_rev IS DISTINCT FROM (SELECT coalesce(max(revision),0) FROM krino.review_events WHERE digest=expected) THEN RETURN false; END IF;
 INSERT INTO krino.review_events(digest,revision,job,payload) VALUES(expected,cursor_rev+1,target,entry);
 INSERT INTO krino.audit(job,action) VALUES(target,'review_appended');
 RETURN true;
END $$;
