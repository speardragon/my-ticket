-- +goose Up
-- 'mcp' marks a token issued by OAuth to an MCP client. It works only through
-- the MCP tools, never on /api directly (SPEC §18.3).
ALTER TABLE api_tokens ADD COLUMN scope TEXT;

-- +goose Down
ALTER TABLE api_tokens DROP COLUMN scope;
