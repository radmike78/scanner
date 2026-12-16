-- One linear tenant-local history per original SBOM. Keep the approval
-- bytes outside the worker input. A stored receipt is never a trust anchor.
CREATE TABLE krino.software_reviews (
 tenant text NOT NULL DEFAULT krino.scope(),
 baseline uuid NOT NULL,
 previous uuid NOT NULL,
 job uuid NOT NULL,
 ordinal bigint GENERATED ALWAYS AS IDENTITY,
 issued timestamptz NOT NULL,
 expires timestamptz NOT NULL CHECK (expires>issued AND expires<=issued+interval '24 hours'),
 feed text NOT NULL CHECK (feed ~ '^[0-9a-f]{64}$'),
 approval bytea NOT NULL CHECK(octet_length(approval) BETWEEN 1 AND 1048576),
 signature bytea NOT NULL CHECK(octet_length(signature) BETWEEN 1 AND 4096),
 PRIMARY KEY(tenant,job),
 UNIQUE(tenant,baseline,previous),
 UNIQUE(tenant,baseline,feed),
 FOREIGN KEY(tenant,baseline) REFERENCES krino.assessments(tenant,job),
 FOREIGN KEY(tenant,previous) REFERENCES krino.jobs(tenant,id),
 FOREIGN KEY(tenant,job) REFERENCES krino.jobs(tenant,id)
);
CREATE INDEX software_latest ON krino.software_reviews(tenant,baseline,ordinal DESC);
ALTER TABLE krino.software_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.software_reviews FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.software_reviews USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());

CREATE FUNCTION krino.software_latest(root uuid)
RETURNS TABLE(target uuid,parent uuid,body bytea,sig bytea,status text,previous_input bytea,current_input bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT r.job,r.previous,r.approval,r.signature,j.state,p.input,j.input
 FROM krino.software_reviews r JOIN krino.jobs j ON j.id=r.job JOIN krino.jobs p ON p.id=r.previous
 WHERE r.baseline=root ORDER BY r.ordinal DESC LIMIT 1;
END $$;

CREATE FUNCTION krino.software_add(root uuid,parent uuid,prior bytea,body bytea,sig bytea,
 taken timestamptz,until_at timestamptz,revision_id text,payload bytea) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE last_id uuid; last_at timestamptz; ticket uuid; tick timestamptz;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 SELECT r.job,r.issued INTO last_id,last_at FROM krino.software_reviews r WHERE r.baseline=root ORDER BY r.ordinal DESC LIMIT 1;
 IF NOT FOUND THEN
   IF EXISTS(SELECT FROM krino.software_reviews WHERE job=root) THEN RAISE EXCEPTION 'derived baseline'; END IF;
   SELECT a.job,a.captured INTO last_id,last_at FROM krino.assessments a JOIN krino.inventory i ON i.job=a.job
   WHERE a.job=root AND i.kind='software_artifact';
 END IF;
 tick:=clock_timestamp();
 IF last_id IS NULL OR parent IS DISTINCT FROM last_id OR taken<=last_at OR taken>tick OR until_at<=tick
   OR NOT EXISTS(SELECT FROM krino.jobs WHERE id=parent AND digest=prior AND format='results'
      AND state IN ('partial','failed','cancelled','timed_out'))
 THEN RAISE EXCEPTION 'software review stale, busy or wrong parent'; END IF;
 SELECT job INTO ticket FROM krino.submit(payload,'results',encode(sha256(body),'hex'),250,128,0,3600,3,0);
 UPDATE krino.jobs SET deadline=least(deadline,until_at) WHERE id=ticket;
 INSERT INTO krino.software_reviews(baseline,previous,job,issued,expires,feed,approval,signature)
 VALUES(root,parent,ticket,taken,until_at,revision_id,body,sig);
 INSERT INTO krino.audit(job,action) VALUES(ticket,'software_review_queued');
 RETURN ticket;
END $$;

DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login,kind FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind IN ('manager','reader') LOOP
   EXECUTE format('GRANT EXECUTE ON FUNCTION krino.software_latest(uuid) TO %I',m.login);
   IF m.kind='manager' THEN
     EXECUTE format('GRANT EXECUTE ON FUNCTION krino.software_add(uuid,uuid,bytea,bytea,bytea,timestamptz,timestamptz,text,bytea) TO %I',m.login);
   END IF;
 END LOOP;
END $$;
