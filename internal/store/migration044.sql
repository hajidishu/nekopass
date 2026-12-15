ALTER TABLE users ADD COLUMN reset_override_at timestamptz;
-- Keep the original renewal boundary after an early traffic reset until that date passes.
ALTER TABLE users ADD COLUMN renewal_reset_at timestamptz;

-- Scheduled resets write the actual period boundaries in their transaction.
-- Other changes, such as purchases and manual quota edits, start a period at once.
CREATE OR REPLACE FUNCTION record_usage_period() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' OR NEW.quota_epoch<>OLD.quota_epoch THEN
  INSERT INTO usage_periods VALUES(NEW.id,NEW.quota_epoch,floor(extract(epoch FROM clock_timestamp()))::bigint);
 END IF;
 RETURN NEW;
END $$;

INSERT INTO schema_version VALUES(44);
