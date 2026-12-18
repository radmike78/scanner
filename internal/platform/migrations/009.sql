-- The reviewed bytes remain in the offline archive. Keep a permanent floor
-- per authority and identifier, even when a later release drops a record.
CREATE TABLE krino.research_history (
 tenant text NOT NULL DEFAULT krino.scope(),
 digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
 signer text NOT NULL CHECK (signer ~ '^[0-9a-f]{64}$'),
 retrieved timestamptz NOT NULL,
 expires timestamptz NOT NULL,
 accepted timestamptz NOT NULL DEFAULT clock_timestamp(),
 signals jsonb NOT NULL CHECK (octet_length(signals::text)<=1048576),
 actor name NOT NULL DEFAULT session_user,
 PRIMARY KEY(tenant,retrieved), UNIQUE(tenant,digest)
);
CREATE TABLE krino.research_floor (
 tenant text NOT NULL DEFAULT krino.scope(),
 source text NOT NULL CHECK (octet_length(source) BETWEEN 1 AND 128),
 issued timestamptz NOT NULL,
 checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
 PRIMARY KEY(tenant,source)
);
ALTER TABLE krino.research_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.research_history FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.research_history USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());
ALTER TABLE krino.research_floor ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.research_floor FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.research_floor USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());

CREATE FUNCTION krino.research_current(pin text, fingerprint text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN coalesce((SELECT digest=pin AND signer=fingerprint AND expires>clock_timestamp()
    FROM krino.research_history ORDER BY retrieved DESC LIMIT 1), false);
END $$;

CREATE FUNCTION krino.research_accept(pin text, fingerprint text, fetched timestamptz, deadline timestamptz, stamps jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE latest timestamptz; total int;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 IF fetched>clock_timestamp() OR deadline<=clock_timestamp() OR deadline>fetched+interval '24 hours'
    OR stamps IS NULL OR jsonb_typeof(stamps)<>'object' OR octet_length(stamps::text)>1048576 THEN RETURN false; END IF;
 SELECT max(retrieved) INTO latest FROM krino.research_history;
 IF fetched<=latest THEN RETURN krino.research_current(pin,fingerprint); END IF;
 SELECT count(*) INTO total FROM jsonb_each(stamps);
 IF total NOT BETWEEN 1 AND 4610 OR EXISTS(
  SELECT FROM jsonb_each(stamps) s LEFT JOIN krino.research_floor f ON f.source=s.key
  WHERE (s.value->>'published')::timestamptz>fetched OR
    (s.value->>'published')::timestamptz<f.issued OR
    ((s.value->>'published')::timestamptz=f.issued AND s.value->>'sha256'<>f.checksum)
 ) THEN RETURN false; END IF;
 INSERT INTO krino.research_floor(source,issued,checksum)
 SELECT key,(value->>'published')::timestamptz,value->>'sha256' FROM jsonb_each(stamps)
 ON CONFLICT (tenant,source) DO UPDATE SET issued=excluded.issued,checksum=excluded.checksum;
 IF (SELECT count(*) FROM krino.research_floor)>100000 THEN RAISE EXCEPTION 'research scope limit'; END IF;
 INSERT INTO krino.research_history(digest,signer,retrieved,expires,signals) VALUES(pin,fingerprint,fetched,deadline,stamps);
 RETURN true;
END $$;

DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login,kind FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind IN ('manager','reader') LOOP
  EXECUTE format('GRANT EXECUTE ON FUNCTION krino.research_current(text,text) TO %I',m.login);
  IF m.kind='manager' THEN
   EXECUTE format('GRANT EXECUTE ON FUNCTION krino.research_accept(text,text,timestamptz,timestamptz,jsonb) TO %I',m.login);
  END IF;
 END LOOP;
END $$;

-- A concurrent publisher cannot advance the tenant head between the
-- check and the existing optimistic fleet write.
CREATE FUNCTION krino.researched_fleet_record(root uuid,prev bigint,target uuid,body bytea,alerts bytea,pin text,fingerprint text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 IF NOT krino.research_current(pin,fingerprint) THEN RETURN false; END IF;
 RETURN krino.fleet_record(root,prev,target,body,alerts);
END $$;
DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind='manager' LOOP
  EXECUTE format('GRANT EXECUTE ON FUNCTION krino.researched_fleet_record(uuid,bigint,uuid,bytea,bytea,text,text) TO %I',m.login);
 END LOOP;
END $$;
