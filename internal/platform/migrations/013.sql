-- Only public projections of the authenticated bundle enter this ledger.
-- Keep the last value per CVE and publisher even across scope omissions.
CREATE TABLE krino.signal_projection_floor (
 tenant text NOT NULL DEFAULT krino.scope(),
 cve text NOT NULL CHECK(cve ~ '^CVE-[0-9]{4}-[0-9]{4,12}$'),
 source text NOT NULL CHECK(source IN ('kev','epss')),
 pin text NOT NULL CHECK(pin ~ '^[a-f0-9]{64}$'),
 value jsonb NOT NULL,
 PRIMARY KEY(tenant,cve,source)
);
ALTER TABLE krino.signal_projection_floor ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.signal_projection_floor FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.signal_projection_floor USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());

-- research_accept already holds the tenant lock and enforces publisher floors.
-- Reject inconsistent interpretations of a particular public source atomically.
CREATE FUNCTION krino.pin_signal_points() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE item record; src text; fingerprint text; fact jsonb; total integer:=0;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 FOR item IN SELECT key,value->'facts' AS facts FROM jsonb_each(NEW.signals)
    WHERE key LIKE 'cve/%' LOOP
  total:=total+1;
  IF total>256 OR item.key !~ '^cve/CVE-[0-9]{4}-[0-9]{4,12}$'
    OR jsonb_typeof(item.facts) IS DISTINCT FROM 'object'
    OR coalesce(item.facts->>'edition','') !~ '^[a-f0-9]{64}$'
    OR item.facts - ARRAY['edition','kev','epss'] <> '{}'::jsonb THEN
    RAISE EXCEPTION 'invalid research point';
  END IF;
  FOREACH src IN ARRAY ARRAY['kev','epss'] LOOP
   fingerprint:=NEW.signals->src->>'sha256';
   fact:=item.facts->src;
   IF fingerprint IS NULL THEN
    IF fact IS NOT NULL THEN RAISE EXCEPTION 'unbound signal'; END IF;
    CONTINUE;
   END IF;
   IF fact IS NULL OR (src='kev' AND jsonb_typeof(fact)<>'boolean')
     OR (src='epss' AND (jsonb_typeof(fact) NOT IN ('number','null')
       OR (fact::text <> 'null' AND (fact::text)::numeric NOT BETWEEN 0 AND 1))) THEN
    RAISE EXCEPTION 'invalid projection';
   END IF;
   INSERT INTO krino.signal_projection_floor AS prior(cve,source,pin,value)
    VALUES(substr(item.key,5),src,fingerprint,fact)
    ON CONFLICT (tenant,cve,source) DO UPDATE SET pin=excluded.pin,value=excluded.value
    WHERE prior.pin<>excluded.pin OR prior.value=excluded.value;
   IF NOT FOUND THEN RAISE EXCEPTION 'conflicting signal projection'; END IF;
  END LOOP;
 END LOOP;
 IF total=0 THEN RAISE EXCEPTION 'empty research projection'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER pin_research_points BEFORE INSERT ON krino.research_history
 FOR EACH ROW EXECUTE FUNCTION krino.pin_signal_points();

CREATE FUNCTION krino.research_points()
RETURNS TABLE(pin text, points jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY
 SELECT h.digest, (SELECT jsonb_object_agg(substr(s.key,5),s.value->'facts')
   FROM jsonb_each(h.signals) s WHERE s.key LIKE 'cve/%')
 FROM (SELECT digest,signals,retrieved FROM krino.research_history
       WHERE tenant=krino.scope() ORDER BY retrieved DESC LIMIT 12) h
 ORDER BY h.retrieved DESC;
END $$;
REVOKE ALL ON FUNCTION krino.research_points() FROM PUBLIC;
DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind IN ('manager','reader') LOOP
  EXECUTE format('GRANT EXECUTE ON FUNCTION krino.research_points() TO %I',m.login);
 END LOOP;
END $$;
