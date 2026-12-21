-- The lease itself is the reservation. Cancellation, retry, submission and
-- expiry therefore cannot leave a second, disconnected accounting record.
CREATE TABLE krino.scan_limits (
 tenant text PRIMARY KEY DEFAULT krino.scope(),
 revision bigint NOT NULL CHECK(revision>0),
 workers int NOT NULL CHECK(workers BETWEEN 1 AND 8),
 slots int NOT NULL CHECK(slots BETWEEN 4 AND workers*4),
 krino int NOT NULL CHECK(krino BETWEEN 1 AND workers),
 trivy int NOT NULL CHECK(trivy BETWEEN 1 AND workers),
 grype int NOT NULL CHECK(grype BETWEEN 1 AND workers),
 clair int NOT NULL CHECK(clair BETWEEN 1 AND workers)
);
ALTER TABLE krino.scan_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.scan_limits FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.scan_limits USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());

-- Reserve every selected engine until handoff. Adaptive batches may run
-- every task concurrently. Only sequential mode guarantees one at a time.
CREATE FUNCTION krino.scan_slots(selection jsonb) RETURNS int
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN selection->>'mode'='sequential' THEN 1 ELSE jsonb_array_length(selection->'engines') END
$$;

CREATE FUNCTION krino.scan_capacity() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 RETURN jsonb_build_object('limits',
   coalesce((SELECT to_jsonb(l) FROM krino.scan_limits l),
    jsonb_build_object('tenant',krino.scope(),'revision',0,'workers',1,'slots',4,'krino',1,'trivy',1,'grype',1,'clair',1)),
   'reserved',(SELECT jsonb_build_object(
      'workers',count(*),'slots',coalesce(sum(krino.scan_slots(request->'selection')),0),
      'krino',count(*) FILTER(WHERE request#>'{selection,engines}' ? 'krino'),
      'trivy',count(*) FILTER(WHERE request#>'{selection,engines}' ? 'trivy'),
      'grype',count(*) FILTER(WHERE request#>'{selection,engines}' ? 'grype'),
      'clair',count(*) FILTER(WHERE request#>'{selection,engines}' ? 'clair'))
    FROM krino.scan_work WHERE state='running'));
END $$;

CREATE FUNCTION krino.set_scan_limits(expected_tenant text, prior bigint, n int, total int,
 k int, t int, g int, c int) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE capacity jsonb;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF current_setting('transaction_isolation')<>'read committed' OR expected_tenant IS DISTINCT FROM krino.scope()
  THEN RAISE EXCEPTION 'invalid capacity scope'; END IF;
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 IF prior IS DISTINCT FROM coalesce((SELECT revision FROM krino.scan_limits),0)
    OR EXISTS(SELECT FROM krino.scan_work WHERE state='running') THEN
  RAISE EXCEPTION 'stale revision or active reservations';
 END IF;
 INSERT INTO krino.scan_limits(revision,workers,slots,krino,trivy,grype,clair)
 VALUES(prior+1,n,total,k,t,g,c)
 ON CONFLICT (tenant) DO UPDATE SET revision=excluded.revision, workers=n, slots=total, krino=k, trivy=t, grype=g, clair=c;
 capacity:=krino.scan_capacity();
 INSERT INTO krino.audit(action) VALUES('scan_limits:'||(capacity->'limits')::text);
 RETURN capacity;
END $$;

-- Replace, rather than overload, the old unscoped claim. The grouped
-- admission check and the state transition share the existing tenant lock.
DROP FUNCTION krino.claim_scan();
DROP INDEX krino.scan_one_worker;
CREATE FUNCTION krino.claim_scan(approved text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE q krino.scan_work; capacity jsonb; limits jsonb; reserved jsonb; engines jsonb;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'current capacity required'; END IF;
 IF NOT EXISTS(SELECT FROM krino.scan_work WHERE state IN ('queued','running') AND available<=clock_timestamp()) THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 UPDATE krino.scan_work SET state=CASE WHEN deadline<=clock_timestamp() THEN 'timed_out'
   WHEN attempts>=2 THEN 'failed' ELSE 'queued' END, token=NULL,expires=NULL
  WHERE state IN ('queued','running') AND (deadline<=clock_timestamp() OR expires<=clock_timestamp());
 -- A processor without a live catalog can reap old leases but cannot claim.
 IF approved IS NULL OR approved !~ '^[a-f0-9]{64}$' THEN RETURN NULL; END IF;
 capacity:=krino.scan_capacity();
 limits:=capacity->'limits';
 reserved:=capacity->'reserved';
 IF (reserved->>'workers')::int >= (limits->>'workers')::int THEN RETURN NULL; END IF;
 FOR q IN SELECT * FROM krino.scan_work WHERE state='queued' AND available<=clock_timestamp()
    AND request#>>'{selection,policy}'=approved ORDER BY available,created,id FOR UPDATE LOOP
  engines:=q.request#>'{selection,engines}';
  IF jsonb_typeof(engines) IS DISTINCT FROM 'array' OR q.deadline<=clock_timestamp()
    OR NOT krino.scan_scope(q.request) THEN
   UPDATE krino.scan_work SET state=CASE WHEN deadline<=clock_timestamp() THEN 'timed_out' ELSE 'blocked' END WHERE id=q.id;
   CONTINUE;
  END IF;
  IF jsonb_array_length(engines) NOT BETWEEN 1 AND 4
    OR NOT engines <@ '["krino","trivy","grype","clair"]'::jsonb
    OR (SELECT count(DISTINCT value) FROM jsonb_array_elements(engines))<>jsonb_array_length(engines)
    OR coalesce(q.request#>>'{selection,mode}','') NOT IN ('adaptive','concurrent','sequential') THEN
   UPDATE krino.scan_work SET state='blocked' WHERE id=q.id;
   CONTINUE;
  END IF;
  IF (reserved->>'slots')::int + krino.scan_slots(q.request->'selection') > (limits->>'slots')::int
    OR EXISTS(SELECT FROM jsonb_array_elements_text(engines) e
      WHERE (reserved->>e)::int >= (limits->>e)::int) THEN CONTINUE; END IF;
  UPDATE krino.scan_work SET token=gen_random_uuid(),expires=least(deadline,clock_timestamp()+interval '30 seconds'),
   state='running',attempts=attempts+1,engines='{}' WHERE id=q.id RETURNING * INTO q;
  INSERT INTO krino.audit(action) VALUES('scan_attempt:'||q.id||':'||q.attempts);
  RETURN jsonb_build_object('id',q.id,'token',q.token,'request',q.request);
 END LOOP;
 RETURN NULL;
END $$;
DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind='manager' LOOP
  EXECUTE format('GRANT EXECUTE ON FUNCTION krino.claim_scan(text),krino.scan_capacity(),krino.set_scan_limits(text,bigint,int,int,int,int,int,int) TO %I',m.login);
 END LOOP;
END $$;
