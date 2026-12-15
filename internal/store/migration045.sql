-- Keep the pending adjustment as the actual next reset. The billing anchor
-- exists only for recurring purchases, including those made permanent later.
ALTER TABLE users RENAME COLUMN reset_anchor_at TO billing_anchor_at;
UPDATE users SET next_reset_at=reset_override_at WHERE reset_override_at IS NOT NULL;
UPDATE users SET billing_anchor_at=NULL, next_reset_at=NULL, reset_index=0
 WHERE (NOT subscription_managed OR reset_index=0)
 AND (billing_anchor_at IS NOT NULL OR next_reset_at IS NOT NULL OR reset_index<>0);
ALTER TABLE users DROP COLUMN reset_override_at, DROP COLUMN renewal_reset_at;
INSERT INTO schema_version VALUES(45);
