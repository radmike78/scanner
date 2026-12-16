-- Operational history only. These summaries cannot confer authority, close a
-- finding, or substitute for the signed review and original worker evidence.
CREATE TABLE krino.fleet_history (
 tenant text NOT NULL DEFAULT krino.scope(),
 baseline uuid NOT NULL,
 revision bigint GENERATED ALWAYS AS IDENTITY,
 job uuid NOT NULL,
 recorded timestamptz NOT NULL DEFAULT clock_timestamp(),
 summary bytea NOT NULL CHECK(octet_length(summary) BETWEEN 1 AND 4194304),
 notices bytea CHECK(octet_length(notices) BETWEEN 1 AND 2097152),
 PRIMARY KEY (tenant,revision),
 FOREIGN KEY (tenant,job) REFERENCES krino.software_reviews(tenant,job)
);
CREATE INDEX fleet_latest ON krino.fleet_history(tenant,baseline,revision DESC);
ALTER TABLE krino.fleet_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.fleet_history FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.fleet_history USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());

CREATE FUNCTION krino.fleet_previous(root uuid)
RETURNS TABLE(seq bigint,body bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT revision,summary FROM krino.fleet_history WHERE baseline=root ORDER BY revision DESC LIMIT 1;
END $$;

-- Expose only operational fields for the exact signed software assessment.
-- The console retains exclusive access to the review ledger and decisions.
CREATE FUNCTION krino.fleet_progress(target uuid)
RETURNS SETOF jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT jsonb_build_object('subject',v->'subject','index',v->'index','action',v->'action',
    'owner',v->'owner','due',v->'due','until',v->'until','at',v->'at')
 FROM krino.software_reviews r JOIN krino.assessments a ON a.job=r.job
 JOIN krino.review_events e ON e.digest=a.digest
 CROSS JOIN LATERAL (SELECT convert_from(e.payload,'UTF8')::jsonb AS v) x
 WHERE r.job=target ORDER BY e.revision;
END $$;

CREATE FUNCTION krino.fleet_record(root uuid,prev bigint,target uuid,body bytea,alerts bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE last_seq bigint; last_job uuid;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 -- Serialize notification cursors per tenant, including concurrent watchers.
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 SELECT revision,job INTO last_seq,last_job FROM krino.fleet_history WHERE baseline=root ORDER BY revision DESC LIMIT 1;
 IF coalesce(last_seq,0) IS DISTINCT FROM prev THEN RAISE EXCEPTION 'changed fleet history'; END IF;
 -- A timer tick can still report missed deadlines for the last known job.
 IF target IS DISTINCT FROM last_job AND NOT EXISTS(
   SELECT FROM krino.software_reviews r JOIN krino.jobs j ON j.id=r.job
   WHERE r.baseline=root AND r.job=target AND j.state='partial' AND r.expires>clock_timestamp()
   AND r.ordinal=(SELECT max(ordinal) FROM krino.software_reviews WHERE baseline=root)
 ) THEN RAISE EXCEPTION 'stale fleet target'; END IF;
 INSERT INTO krino.fleet_history(baseline,job,summary,notices) VALUES(root,target,body,alerts);
 INSERT INTO krino.audit(job,action) VALUES(target,'fleet_recorded');
 RETURN true;
END $$;

CREATE FUNCTION krino.fleet_notices(after_seq bigint) RETURNS TABLE(seq bigint,occurred timestamptz,root uuid,target uuid,alerts bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT revision,recorded,baseline,job,notices FROM krino.fleet_history
 WHERE revision>after_seq AND notices IS NOT NULL ORDER BY revision LIMIT 32;
END $$;

DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login,kind FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind IN ('manager','reader') LOOP
   EXECUTE format('GRANT EXECUTE ON FUNCTION krino.fleet_previous(uuid),krino.fleet_progress(uuid),krino.fleet_notices(bigint) TO %I',m.login);
   IF m.kind='manager' THEN
     EXECUTE format('GRANT EXECUTE ON FUNCTION krino.fleet_record(uuid,bigint,uuid,bytea,bytea) TO %I',m.login);
   END IF;
 END LOOP;
END $$;
