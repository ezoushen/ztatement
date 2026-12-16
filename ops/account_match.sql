-- Run only on the Rakazo authority, inside a read-only transaction. Parameters
-- are the operator's fresh client, redirect URI, start and completion seconds.
-- Never resolve a subject from a message, display name, token or supplied UID.
WITH consent AS (
  SELECT c."userId", c."clientId", c."createdAt", c.resources, c.scopes,
         count(*) OVER () AS matches
  FROM public."oauthConsent" c
  WHERE c."clientId" = $1
)
SELECT m."userId" AS subject
FROM consent c
JOIN public."oauthClient" a ON a."clientId" = c."clientId"
JOIN public."user" u ON u.id = c."userId"
JOIN public.space_members m ON m."userId" = u.id
JOIN public.spaces s ON s.id = m."spaceId" AND s."organizationId" = m."organizationId"
WHERE current_setting('transaction_read_only') = 'on'
  AND c.matches = 1
  AND c.resources = ARRAY['https://chat.example.invalid/api/mcp']
  AND c.scopes = ARRAY['mcp:use']
  AND a.name = 'ztatement account check'
  AND a."tokenEndpointAuthMethod" = 'none'
  AND a."redirectUris" = ARRAY[$2::text]
  AND $2::text ~ '^http://127[.]0[.]0[.]1:[0-9]{4,5}/callback$'
  AND a."grantTypes" = ARRAY['authorization_code']
  AND a.disabled IS NOT TRUE AND a."skipConsent" IS NOT TRUE
  AND a."createdAt" >= to_timestamp($3) AT TIME ZONE 'UTC' - interval '5 seconds'
  AND c."createdAt" >= a."createdAt"
  AND c."createdAt" <= to_timestamp($4) AT TIME ZONE 'UTC' + interval '5 seconds'
  AND $4::bigint BETWEEN $3::bigint AND $3::bigint + 600
  AND now() BETWEEN to_timestamp($4) - interval '5 seconds' AND to_timestamp($4) + interval '5 minutes'
  AND m."spaceId" = '00000000000000000000000000000001'
  AND u."deactivatedAt" IS NULL AND s."pausedAt" IS NULL AND s."deletingAt" IS NULL;
