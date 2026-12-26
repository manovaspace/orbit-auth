package migrations

import (
	"context"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/manovaspace/orbit-auth/internal/domain"
	"github.com/manovaspace/orbit-auth/internal/infrastructure/postgres"
	"github.com/manovaspace/orbit-auth/internal/testutil"
)

// legacyLastMigration is the last file the previous hand-written runner applied.
// Later migrations run through goose after adoption, as they do on production.
const legacyLastMigration = "013_mobile_verified.sql"

// allSchemas lists every schema a table can be in before and after migration
// 024. Tables stay in public until 024 runs; goose_db_version never moves.
var allSchemas = []string{"public", "identity", "tenancy", "platform"}

// schemaOf returns the schema a table is in once every migration is applied.
// Migration 024 moves the tables listed here. Every other table, and
// goose_db_version, stays in public.
func schemaOf(table string) string {
	switch table {
	case "users", "user_identities", "otp_challenges", "refresh_tokens", "api_tokens", "oauth_sign_in_states":
		return "identity"
	case "organizations", "organization_memberships", "organization_invites", "organization_slugs", "organization_provisions":
		return "tenancy"
	case "feature_flags", "outbox_events", "audit_events":
		return "platform"
	}
	return "public"
}

// applyLegacyRunner reproduces the state the previous hand-written runner left
// behind: schema_migrations with every file name through legacyLastMigration and
// the Up SQL applied.
func applyLegacyRunner(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		name TEXT PRIMARY KEY,
		applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	entries, err := files.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".sql") && entry.Name() <= legacyLastMigration {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		body, err := files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, legacyUp(t, string(body))); err != nil {
			t.Fatalf("apply legacy %s: %v", name, err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1)`, name); err != nil {
			t.Fatalf("record legacy %s: %v", name, err)
		}
	}
}

func legacyUp(t *testing.T, sql string) string {
	t.Helper()
	const marker = "-- +goose Up"
	idx := strings.Index(sql, marker)
	if idx < 0 {
		t.Fatalf("migration has no Up marker")
	}
	up := sql[idx+len(marker):]
	if down := strings.Index(up, "-- +goose Down"); down >= 0 {
		up = up[:down]
	}
	return strings.TrimSpace(up)
}

func insertLegacyData(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	statements := []string{
		`INSERT INTO users (id, email, mobile, password_hash, display_name, status)
		 VALUES ('11111111-1111-1111-1111-111111111111', 'person@example.com', '+989121234567', 'hash-1', 'Person', 'active')`,
		`INSERT INTO otp_challenges (id, identifier, channel, code_hash, expires_at)
		 VALUES ('22222222-2222-2222-2222-222222222222', 'person@example.com', 'email', 'code-hash', NOW() + INTERVAL '10 minutes')`,
		`INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at)
		 VALUES ('33333333-3333-3333-3333-333333333333', '11111111-1111-1111-1111-111111111111', 'refresh-hash', NOW() + INTERVAL '30 days')`,
		`INSERT INTO api_tokens (id, user_id, name, prefix, token_hash, scopes)
		 VALUES ('44444444-4444-4444-4444-444444444444', '11111111-1111-1111-1111-111111111111', 'deploy', 'abcdefgh', 'token-hash', ARRAY['read'])`,
		`INSERT INTO organizations (id, name, slug)
		 VALUES ('55555555-5555-5555-5555-555555555555', 'Legacy Org', 'legacy-org')`,
		`INSERT INTO organization_memberships (org_id, user_id, status)
		 VALUES ('55555555-5555-5555-5555-555555555555', '11111111-1111-1111-1111-111111111111', 'active')`,
	}
	for _, statement := range statements {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatalf("insert legacy data: %v", err)
		}
	}
}

func TestFreshDatabaseAppliesEmbeddedMigrations(t *testing.T) {
	db := testutil.OpenPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	m, err := Open(db.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()

	results, err := m.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 26 {
		t.Fatalf("applied %d migrations, want 26", len(results))
	}
	for _, table := range []string{"users", "otp_challenges", "refresh_tokens", "api_tokens", "organizations", "organization_memberships", "organization_invites", "organization_provisions", "outbox_events", "feature_flags", "oauth_sign_in_states", "user_identities", "goose_db_version"} {
		if !tableExists(t, ctx, db.Pool, schemaOf(table), table) {
			t.Fatalf("%s was not created in %s", table, schemaOf(table))
		}
	}
	if !columnExists(t, ctx, db.Pool, schemaOf("users"), "users", "email_verified_at") {
		t.Fatal("users.email_verified_at was not created")
	}
	if !columnExists(t, ctx, db.Pool, schemaOf("organizations"), "organizations", "status") {
		t.Fatal("organizations.status was not created")
	}
	if current, target, err := m.Version(ctx); err != nil || current != 26 || target != 26 {
		t.Fatalf("version = %d/%d, err=%v, want 26/26", current, target, err)
	}
}

// TestAdoptionOnLegacyDatabaseChangesNothing is the production adoption proof:
// a database created by the old runner (real users, OTP, session and API-token
// rows) is adopted without running migration SQL. Table and index relfilenodes
// and every row must be identical afterwards. Only migrations 014 to 024,
// which the old runner never applied, run, and a second `up` is a no-op.
func TestAdoptionOnLegacyDatabaseChangesNothing(t *testing.T) {
	db := testutil.OpenPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	applyLegacyRunner(t, ctx, db.Pool)
	insertLegacyData(t, ctx, db.Pool)
	beforeSchema := schemaSnapshot(t, ctx, db.Pool, allSchemas...)
	beforeData := dataSnapshot(t, ctx, db.Pool)
	beforeLegacy := legacySnapshot(t, ctx, db.Pool)

	m, err := Open(db.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()

	results, err := m.Up(ctx)
	if err != nil {
		t.Fatalf("adopt legacy database: %v", err)
	}
	assertAppliedVersions(t, results, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26)

	if after := schemaSnapshot(t, ctx, db.Pool, allSchemas...); after != beforeSchema {
		t.Fatalf("adoption changed the schema:\nbefore: %s\nafter:  %s", beforeSchema, after)
	}
	if after := dataSnapshot(t, ctx, db.Pool); after != beforeData {
		t.Fatalf("adoption changed the data:\nbefore: %s\nafter:  %s", beforeData, after)
	}
	if after := legacySnapshot(t, ctx, db.Pool); after != beforeLegacy {
		t.Fatalf("adoption changed schema_migrations:\nbefore: %s\nafter:  %s", beforeLegacy, after)
	}
	if current, target, err := m.Version(ctx); err != nil || current != 26 || target != 26 {
		t.Fatalf("version = %d/%d, err=%v, want 26/26", current, target, err)
	}
	assertGooseRows(t, ctx, db.Pool, db.Schema, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26)

	// A second migrate up must change nothing and run no migration.
	again, err := m.Up(ctx)
	if err != nil {
		t.Fatalf("second adoption: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("second up ran %d migrations, want 0", len(again))
	}
	if after := schemaSnapshot(t, ctx, db.Pool, allSchemas...); after != beforeSchema {
		t.Fatalf("second up changed the schema:\nbefore: %s\nafter:  %s", beforeSchema, after)
	}
	if after := dataSnapshot(t, ctx, db.Pool); after != beforeData {
		t.Fatalf("second up changed the data:\nbefore: %s\nafter:  %s", beforeData, after)
	}
}

// TestStatusBeforeUpStillAdopts covers the dangerous order: goose creates an
// empty version table when status runs first. Adoption must still map the
// legacy versions, or up would re-run ALTER statements.
func TestStatusBeforeUpStillAdopts(t *testing.T) {
	db := testutil.OpenPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	applyLegacyRunner(t, ctx, db.Pool)
	insertLegacyData(t, ctx, db.Pool)
	beforeSchema := schemaSnapshot(t, ctx, db.Pool, allSchemas...)
	beforeData := dataSnapshot(t, ctx, db.Pool)
	beforeLegacy := legacySnapshot(t, ctx, db.Pool)

	m, err := Open(db.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()

	if _, err := m.Status(ctx); err != nil {
		t.Fatalf("status on legacy database: %v", err)
	}
	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("up after status: %v", err)
	}
	if after := schemaSnapshot(t, ctx, db.Pool, allSchemas...); after != beforeSchema {
		t.Fatalf("status then up changed the schema:\nbefore: %s\nafter:  %s", beforeSchema, after)
	}
	if after := dataSnapshot(t, ctx, db.Pool); after != beforeData {
		t.Fatalf("status then up changed the data")
	}
	if after := legacySnapshot(t, ctx, db.Pool); after != beforeLegacy {
		t.Fatalf("status then up changed schema_migrations")
	}
	assertGooseRows(t, ctx, db.Pool, db.Schema, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26)
}

func TestEmailVerifiedBackfillLeavesExistingUsersVerified(t *testing.T) {
	db := testutil.OpenPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	m, err := Open(db.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()

	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	// Roll 014 through 007 back so the next insert represents an account created
	// before self-serve sign-up existed and before the outbox table.
	rollBackIdentityConstraints(t, ctx, m)
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 018: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 017: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 016: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 015: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 014: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 013: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 012: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 011: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 010: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 009: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 008: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 007: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO users (id, email, password_hash, status)
		VALUES ('11111111-1111-1111-1111-111111111111', 'legacy@example.com', 'hash', 'active')`); err != nil {
		t.Fatal(err)
	}

	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("reapply 007 to 014: %v", err)
	}
	var verified, created *time.Time
	if err := db.Pool.QueryRow(ctx,
		`SELECT email_verified_at, created_at FROM users WHERE email = 'legacy@example.com'`).Scan(&verified, &created); err != nil {
		t.Fatal(err)
	}
	if verified == nil {
		t.Fatal("backfill left the existing email unverified")
	}
	if created == nil || !verified.Equal(*created) {
		t.Fatalf("email_verified_at = %v, want created_at %v", verified, created)
	}

	store := postgres.New(db.Pool)
	user, err := store.FindByEmail(ctx, "legacy@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !user.EmailVerified || user.Status != domain.UserActive {
		t.Fatalf("backfilled user = %+v, want active and verified", user)
	}
}

func TestDownRemovesTheLastMigrationAndUpReappliesIt(t *testing.T) {
	db := testutil.OpenPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	m, err := Open(db.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()

	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	rollBackIdentityConstraints(t, ctx, m)
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("down 018: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("down 017: %v", err)
	}
	result, err := m.Down(ctx)
	if err != nil {
		t.Fatalf("down 016: %v", err)
	}
	if result.Source.Version != 16 {
		t.Fatalf("rolled back version %d, want 16", result.Source.Version)
	}
	if tableExists(t, ctx, db.Pool, db.Schema, "oauth_sign_in_states") || tableExists(t, ctx, db.Pool, db.Schema, "user_identities") {
		t.Fatal("down of 016 left the Google sign-in tables in place")
	}
	result, err = m.Down(ctx)
	if err != nil {
		t.Fatalf("down 015: %v", err)
	}
	if result.Source.Version != 15 {
		t.Fatalf("rolled back version %d, want 15", result.Source.Version)
	}
	if columnExists(t, ctx, db.Pool, db.Schema, "users", "username") || indexExists(t, ctx, db.Pool, db.Schema, "users_username_idx") {
		t.Fatal("down of 015 left users.username in place")
	}
	result, err = m.Down(ctx)
	if err != nil {
		t.Fatalf("down 014: %v", err)
	}
	if result.Source.Version != 14 {
		t.Fatalf("rolled back version %d, want 14", result.Source.Version)
	}
	if columnExists(t, ctx, db.Pool, db.Schema, "organizations", "status") || tableExists(t, ctx, db.Pool, db.Schema, "organization_provisions") {
		t.Fatal("down of 014 left the organization status objects in place")
	}
	result, err = m.Down(ctx)
	if err != nil {
		t.Fatalf("down 013: %v", err)
	}
	if result.Source.Version != 13 {
		t.Fatalf("rolled back version %d, want 13", result.Source.Version)
	}
	if columnExists(t, ctx, db.Pool, db.Schema, "users", "mobile_verified_at") {
		t.Fatal("down of 013 left users.mobile_verified_at in place")
	}
	result, err = m.Down(ctx)
	if err != nil {
		t.Fatalf("down 012: %v", err)
	}
	if result.Source.Version != 12 {
		t.Fatalf("rolled back version %d, want 12", result.Source.Version)
	}

	result, err = m.Down(ctx)
	if err != nil {
		t.Fatalf("down: %v", err)
	}
	if result.Source.Version != 11 {
		t.Fatalf("rolled back version %d, want 11", result.Source.Version)
	}
	if columnExists(t, ctx, db.Pool, db.Schema, "organizations", "slug") || tableExists(t, ctx, db.Pool, db.Schema, "organization_slugs") {
		t.Fatal("down left the organization slugs in place")
	}
	if !columnExists(t, ctx, db.Pool, db.Schema, "organization_memberships", "role") {
		t.Fatal("down of 011 removed organization_memberships.role from 010")
	}

	result, err = m.Down(ctx)
	if err != nil {
		t.Fatalf("down 010: %v", err)
	}
	if result.Source.Version != 10 {
		t.Fatalf("rolled back version %d, want 10", result.Source.Version)
	}
	if columnExists(t, ctx, db.Pool, db.Schema, "organization_memberships", "role") {
		t.Fatal("down left organization_memberships.role in place")
	}
	if !tableExists(t, ctx, db.Pool, db.Schema, "feature_flags") {
		t.Fatal("down of 010 removed feature_flags from 009")
	}

	result, err = m.Down(ctx)
	if err != nil {
		t.Fatalf("down 009: %v", err)
	}
	if result.Source.Version != 9 {
		t.Fatalf("rolled back version %d, want 9", result.Source.Version)
	}
	if tableExists(t, ctx, db.Pool, db.Schema, "feature_flags") {
		t.Fatal("down left feature_flags in place")
	}
	if !tableExists(t, ctx, db.Pool, db.Schema, "outbox_events") {
		t.Fatal("down of 009 removed outbox_events from 008")
	}
	if !columnExists(t, ctx, db.Pool, db.Schema, "users", "email_verified_at") {
		t.Fatal("down of 009 removed users.email_verified_at from 007")
	}
	if !tableExists(t, ctx, db.Pool, db.Schema, "organization_invites") {
		t.Fatal("down of 009 removed organization_invites from 006")
	}
	if !columnExists(t, ctx, db.Pool, db.Schema, "refresh_tokens", "org_id") {
		t.Fatal("down of 009 removed refresh_tokens.org_id from 005")
	}

	// A second rollback removes migration 008.
	result, err = m.Down(ctx)
	if err != nil {
		t.Fatalf("second down: %v", err)
	}
	if result.Source.Version != 8 {
		t.Fatalf("rolled back version %d, want 8", result.Source.Version)
	}
	if tableExists(t, ctx, db.Pool, db.Schema, "outbox_events") {
		t.Fatal("down left outbox_events in place")
	}
	if !columnExists(t, ctx, db.Pool, db.Schema, "users", "email_verified_at") {
		t.Fatal("down of 008 removed users.email_verified_at from 007")
	}
	if !tableExists(t, ctx, db.Pool, db.Schema, "organization_invites") {
		t.Fatal("down of 008 removed organization_invites from 006")
	}
	if !columnExists(t, ctx, db.Pool, db.Schema, "refresh_tokens", "org_id") {
		t.Fatal("down of 008 removed refresh_tokens.org_id from 005")
	}

	// A third rollback removes migration 007 as well.
	result, err = m.Down(ctx)
	if err != nil {
		t.Fatalf("third down: %v", err)
	}
	if result.Source.Version != 7 {
		t.Fatalf("rolled back version %d, want 7", result.Source.Version)
	}
	if columnExists(t, ctx, db.Pool, db.Schema, "users", "email_verified_at") {
		t.Fatal("down left users.email_verified_at in place")
	}
	if !tableExists(t, ctx, db.Pool, db.Schema, "organization_invites") {
		t.Fatal("down of 007 removed organization_invites from 006")
	}
	if !columnExists(t, ctx, db.Pool, db.Schema, "refresh_tokens", "org_id") {
		t.Fatal("down of 007 removed refresh_tokens.org_id from 005")
	}

	// A fourth rollback removes migration 006 as well.
	result, err = m.Down(ctx)
	if err != nil {
		t.Fatalf("fourth down: %v", err)
	}
	if result.Source.Version != 6 {
		t.Fatalf("rolled back version %d, want 6", result.Source.Version)
	}
	if tableExists(t, ctx, db.Pool, db.Schema, "organization_invites") {
		t.Fatal("down left organization_invites in place")
	}
	if !columnExists(t, ctx, db.Pool, db.Schema, "refresh_tokens", "org_id") {
		t.Fatal("down of 006 removed refresh_tokens.org_id from 005")
	}
	if !tableExists(t, ctx, db.Pool, db.Schema, "organizations") {
		t.Fatal("down removed organizations from migration 004")
	}
	if !tableExists(t, ctx, db.Pool, db.Schema, "api_tokens") {
		t.Fatal("down removed api_tokens from migration 003")
	}

	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("reapply after down: %v", err)
	}
	if !tableExists(t, ctx, db.Pool, schemaOf("feature_flags"), "feature_flags") {
		t.Fatal("up after down did not recreate feature_flags")
	}
	if !columnExists(t, ctx, db.Pool, schemaOf("users"), "users", "email_verified_at") {
		t.Fatal("up after down did not recreate users.email_verified_at")
	}
	if !columnExists(t, ctx, db.Pool, schemaOf("refresh_tokens"), "refresh_tokens", "org_id") {
		t.Fatal("up after down did not recreate refresh_tokens.org_id")
	}
	if !tableExists(t, ctx, db.Pool, schemaOf("organization_invites"), "organization_invites") {
		t.Fatal("up after down did not recreate organization_invites")
	}
	if !tableExists(t, ctx, db.Pool, schemaOf("outbox_events"), "outbox_events") {
		t.Fatal("up after down did not recreate outbox_events")
	}
	if !columnExists(t, ctx, db.Pool, schemaOf("organizations"), "organizations", "status") || !tableExists(t, ctx, db.Pool, schemaOf("organization_provisions"), "organization_provisions") {
		t.Fatal("up after down did not recreate the organization status objects")
	}
}

// schemaSnapshot is stable text for every legacy table and index, in the given
// schemas. A relfilenode changes when an object is dropped and recreated; a
// table moved by SET SCHEMA (migration 024) keeps its relfilenode, so the text
// is the same before and after the move.
func schemaSnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool, schemas ...string) string {
	t.Helper()
	// users_mobile_idx is not listed: migration 019 drops it on purpose.
	// otp_challenges_identifier_idx is not listed either: migration 023 replaces
	// it with otp_challenges_lookup_idx on purpose.
	const query = `
		SELECT c.relname || ':' || c.relfilenode::text || ':' || c.relkind::text
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = ANY($1::text[])
		  AND c.relname IN (
			'users', 'users_email_key', 'users_mobile_key', 'users_pkey',
			'otp_challenges', 'otp_challenges_pkey',
			'refresh_tokens', 'refresh_tokens_pkey',
			'api_tokens', 'api_tokens_pkey', 'api_tokens_prefix_idx', 'api_tokens_user_idx',
			'organizations', 'organizations_pkey',
			'organization_memberships', 'organization_memberships_pkey', 'organization_memberships_user_idx'
		  )
		ORDER BY c.relname`
	rows, err := pool.Query(ctx, query, schemas)
	if err != nil {
		t.Fatalf("read schema snapshot: %v", err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

func dataSnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool) string {
	t.Helper()
	queries := []string{
		`SELECT id::text || '|' || COALESCE(email, '') || '|' || COALESCE(mobile, '') || '|' || COALESCE(password_hash, '') || '|' || COALESCE(display_name, '') || '|' || status FROM users ORDER BY id`,
		`SELECT id::text || '|' || identifier || '|' || channel || '|' || code_hash || '|' || attempts::text FROM otp_challenges ORDER BY id`,
		`SELECT id::text || '|' || user_id::text || '|' || token_hash || '|' || (revoked_at IS NULL)::text FROM refresh_tokens ORDER BY id`,
		`SELECT id::text || '|' || user_id::text || '|' || name || '|' || prefix || '|' || token_hash || '|' || array_to_string(scopes, ',') FROM api_tokens ORDER BY id`,
		`SELECT id::text || '|' || name FROM organizations ORDER BY id`,
		`SELECT org_id::text || '|' || user_id::text || '|' || status FROM organization_memberships ORDER BY org_id, user_id`,
	}
	var lines []string
	for _, query := range queries {
		rows, err := pool.Query(ctx, query)
		if err != nil {
			t.Fatalf("read data snapshot: %v", err)
		}
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			lines = append(lines, line)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		rows.Close()
	}
	return strings.Join(lines, "\n")
}

func legacySnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool) string {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT name || '|' || applied_at::text FROM schema_migrations ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

func tableExists(t *testing.T, ctx context.Context, pool *pgxpool.Pool, schema, name string) bool {
	t.Helper()
	var exists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ('r', 'p')
		)`, schema, name).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	return exists
}

func indexExists(t *testing.T, ctx context.Context, pool *pgxpool.Pool, schema, name string) bool {
	t.Helper()
	var exists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_indexes WHERE schemaname = $1 AND indexname = $2
		)`, schema, name).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	return exists
}

func columnExists(t *testing.T, ctx context.Context, pool *pgxpool.Pool, schema, table, column string) bool {
	t.Helper()
	var exists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = $1 AND table_name = $2 AND column_name = $3
		)`, schema, table, column).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	return exists
}

func assertGooseRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, schema string, want ...int64) {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT version_id FROM "`+schema+`".goose_db_version WHERE is_applied ORDER BY id`)
	if err != nil {
		t.Fatalf("read goose_db_version: %v", err)
	}
	defer rows.Close()
	var got []int64
	for rows.Next() {
		var version int64
		if err := rows.Scan(&version); err != nil {
			t.Fatal(err)
		}
		got = append(got, version)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("goose versions = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("goose versions = %v, want %v", got, want)
		}
	}
}

func TestMembershipRoleBackfillMakesEarliestActiveMemberOwner(t *testing.T) {
	db := testutil.OpenPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	m, err := Open(db.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()

	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	rollBackIdentityConstraints(t, ctx, m)
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 018: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 017: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 016: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 015: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 014: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 013: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 012: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 011: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 010: %v", err)
	}

	const (
		u1   = "a0000000-0000-0000-0000-000000000001"
		u2   = "a0000000-0000-0000-0000-000000000002"
		u3   = "a0000000-0000-0000-0000-000000000003"
		u4   = "a0000000-0000-0000-0000-000000000004"
		orgA = "b1000000-0000-0000-0000-00000000000a"
		orgB = "b2000000-0000-0000-0000-00000000000b"
		orgC = "b3000000-0000-0000-0000-00000000000c"
	)
	for i, id := range []string{u1, u2, u3, u4} {
		if _, err := db.Pool.Exec(ctx,
			`INSERT INTO users (id, email, password_hash, status) VALUES ($1, $2, 'hash', 'active')`,
			id, "user"+string(rune('1'+i))+"@example.com"); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{orgA, orgB, orgC} {
		if _, err := db.Pool.Exec(ctx, `INSERT INTO organizations (id, name) VALUES ($1, 'Org')`, id); err != nil {
			t.Fatal(err)
		}
	}
	// orgA: u1 is earliest and active, u2 later. orgB: u3 is earliest but
	// suspended, u4 is the earliest active. orgC: only a suspended member.
	memberships := []struct {
		org, user, status, at string
	}{
		{orgA, u1, "active", "2026-01-01T00:00:00Z"},
		{orgA, u2, "active", "2026-01-02T00:00:00Z"},
		{orgB, u3, "suspended", "2026-01-01T00:00:00Z"},
		{orgB, u4, "active", "2026-01-03T00:00:00Z"},
		{orgC, u3, "suspended", "2026-01-01T00:00:00Z"},
	}
	for _, row := range memberships {
		if _, err := db.Pool.Exec(ctx,
			`INSERT INTO organization_memberships (org_id, user_id, status, created_at) VALUES ($1, $2, $3, $4)`,
			row.org, row.user, row.status, row.at); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("reapply 010 to 014: %v", err)
	}
	want := map[[2]string]string{
		{orgA, u1}: "owner",
		{orgA, u2}: "member",
		{orgB, u3}: "member",
		{orgB, u4}: "owner",
		{orgC, u3}: "member",
	}
	for key, role := range want {
		var got string
		if err := db.Pool.QueryRow(ctx,
			`SELECT role FROM organization_memberships WHERE org_id = $1 AND user_id = $2`, key[0], key[1]).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != role {
			t.Fatalf("org %s user %s role = %q, want %q", key[0], key[1], got, role)
		}
	}
	if _, err := db.Pool.Exec(ctx,
		`UPDATE organization_memberships SET role = 'root' WHERE org_id = $1 AND user_id = $2`, orgA, u2); err == nil {
		t.Fatal("role check constraint accepted an unknown role")
	}
}

func TestOrganizationSlugBackfill(t *testing.T) {
	db := testutil.OpenPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	m, err := Open(db.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	rollBackIdentityConstraints(t, ctx, m)
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 018: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 017: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 016: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 015: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 014: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 013: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 012: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 011: %v", err)
	}

	orgs := []struct{ id, name, created, want string }{
		{"c0000000-0000-0000-0000-000000000001", "Fryto", "2026-01-01T00:00:00Z", "fryto"},
		{"c0000000-0000-0000-0000-000000000002", "fryto", "2026-01-02T00:00:00Z", "org-c00000000000"},
		{"c0000000-0000-0000-0000-000000000003", "Acme Café & Co", "2026-01-03T00:00:00Z", "acme-caf-co"},
		{"d0000000-0000-0000-0000-000000000004", "فرایتو", "2026-01-04T00:00:00Z", "org-d00000000000"},
		{"e0000000-0000-0000-0000-000000000005", "Admin", "2026-01-05T00:00:00Z", "org-e00000000000"},
		{"f0000000-0000-0000-0000-000000000006", "9 Lives", "2026-01-06T00:00:00Z", "org-f00000000000"},
	}
	for _, org := range orgs {
		if _, err := db.Pool.Exec(ctx,
			`INSERT INTO organizations (id, name, created_at) VALUES ($1, $2, $3)`, org.id, org.name, org.created); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("reapply 011 to 014: %v", err)
	}
	for _, org := range orgs {
		var slug string
		if err := db.Pool.QueryRow(ctx, `SELECT slug FROM organizations WHERE id = $1`, org.id).Scan(&slug); err != nil {
			t.Fatal(err)
		}
		if slug != org.want {
			t.Fatalf("%q got slug %q, want %q", org.name, slug, org.want)
		}
		var registered int
		if err := db.Pool.QueryRow(ctx,
			`SELECT count(*) FROM organization_slugs WHERE org_id = $1 AND slug = $2 AND retired_at IS NULL`, org.id, slug).Scan(&registered); err != nil || registered != 1 {
			t.Fatalf("%q registry rows = %d, %v; want 1", org.name, registered, err)
		}
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE organizations SET slug = 'Bad_Slug' WHERE id = $1`, orgs[0].id); err == nil {
		t.Fatal("format check accepted an invalid slug")
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE organizations SET slug = 'acme-caf-co' WHERE id = $1`, orgs[0].id); err == nil {
		t.Fatal("unique index accepted a duplicate slug")
	}
}

func TestMobileVerifiedBackfillsExistingMobileAccounts(t *testing.T) {
	db := testutil.OpenPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	m, err := Open(db.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()

	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	rollBackIdentityConstraints(t, ctx, m)
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 018: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 017: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 016: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 015: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 014: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 013: %v", err)
	}
	// Accounts that existed before 013: one from a mobile OTP, one by email only.
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO users (id, mobile, status) VALUES ('c1000000-0000-0000-0000-000000000001', '+989121230004', 'active')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO users (id, email, status) VALUES ('c1000000-0000-0000-0000-000000000003', 'mail-only@example.com', 'active')`); err != nil {
		t.Fatal(err)
	}

	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("reapply 013 and 014: %v", err)
	}
	var mobileVerified *time.Time
	if err := db.Pool.QueryRow(ctx,
		`SELECT mobile_verified_at FROM users WHERE mobile = '+989121230004'`).Scan(&mobileVerified); err != nil {
		t.Fatal(err)
	}
	if mobileVerified == nil {
		t.Fatal("backfill left an existing mobile account unverified")
	}
	var emailOnly *time.Time
	if err := db.Pool.QueryRow(ctx,
		`SELECT mobile_verified_at FROM users WHERE email = 'mail-only@example.com'`).Scan(&emailOnly); err != nil {
		t.Fatal(err)
	}
	if emailOnly != nil {
		t.Fatal("backfill marked an email-only account's mobile verified")
	}
}

// TestOrganizationStatusMigrationAppliesAndRollsBackCleanly covers migration 014
// on a database at 013 that already holds a user-issued invitation. It checks
// the defaults on existing rows, the status and inviter constraints and the
// provision table, then that a rollback restores the 013 shape exactly and
// deletes only the staff-issued invitations it has to.
func TestOrganizationStatusMigrationAppliesAndRollsBackCleanly(t *testing.T) {
	db := testutil.OpenPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	m, err := Open(db.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()

	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	rollBackIdentityConstraints(t, ctx, m)
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 018: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 017: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 016: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 015: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 014: %v", err)
	}
	beforeShape := shapeSnapshot(t, ctx, db.Pool, db.Schema)

	for _, statement := range []string{
		`INSERT INTO users (id, email, password_hash, status)
		 VALUES ('a1000000-0000-0000-0000-000000000001', 'owner@example.com', 'hash', 'active')`,
		`INSERT INTO organizations (id, name, slug)
		 VALUES ('a2000000-0000-0000-0000-000000000002', 'Existing', 'existing')`,
		`INSERT INTO organization_invites (id, org_id, email, token_hash, inviter_id, expires_at)
		 VALUES ('a3000000-0000-0000-0000-000000000003', 'a2000000-0000-0000-0000-000000000002',
		         'invitee@example.com', 'user-token-hash', 'a1000000-0000-0000-0000-000000000001',
		         NOW() + INTERVAL '7 days')`,
	} {
		if _, err := db.Pool.Exec(ctx, statement); err != nil {
			t.Fatalf("insert 013 data: %v", err)
		}
	}

	results, err := m.Up(ctx)
	if err != nil {
		t.Fatalf("apply 014 to 024: %v", err)
	}
	assertAppliedVersions(t, results, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26)
	if shapeSnapshot(t, ctx, db.Pool, "tenancy") == beforeShape {
		t.Fatal("migration 014 left the organization shape unchanged")
	}
	if shapeSnapshot(t, ctx, db.Pool, "tenancy") == beforeShape {
		t.Fatal("migration 014 left the organization shape unchanged")
	}
	var status, reason string
	var suspendedAt *time.Time
	if err := db.Pool.QueryRow(ctx,
		`SELECT status, suspended_at, suspended_reason FROM organizations WHERE id = 'a2000000-0000-0000-0000-000000000002'`,
	).Scan(&status, &suspendedAt, &reason); err != nil {
		t.Fatal(err)
	}
	if status != "active" || suspendedAt != nil || reason != "" {
		t.Fatalf("existing organization after 014 has status %q, suspended_at %v, reason %q; want active, NULL and empty", status, suspendedAt, reason)
	}

	// Each statement must fail on the constraint that migration 014 adds for it,
	// so a failure for any other reason does not pass the check.
	for _, rejected := range []struct{ name, statement, constraint string }{
		{"unknown organization status", `UPDATE organizations SET status = 'paused' WHERE id = 'a2000000-0000-0000-0000-000000000002'`, "organizations_status_check"},
		{"invitation without an inviter", `INSERT INTO organization_invites (id, org_id, email, token_hash, expires_at)
		 VALUES ('a3000000-0000-0000-0000-000000000005', 'a2000000-0000-0000-0000-000000000002', 'nobody@example.com', 'no-inviter-hash', NOW() + INTERVAL '7 days')`, "organization_invites_one_inviter_chk"},
		{"invitation with two inviters", `INSERT INTO organization_invites (id, org_id, email, token_hash, inviter_id, inviter_staff_subject, expires_at)
		 VALUES ('a3000000-0000-0000-0000-000000000006', 'a2000000-0000-0000-0000-000000000002', 'both@example.com', 'two-inviters-hash', 'a1000000-0000-0000-0000-000000000001', 'staff-1', NOW() + INTERVAL '7 days')`, "organization_invites_one_inviter_chk"},
		{"empty staff subject", `INSERT INTO organization_invites (id, org_id, email, token_hash, inviter_staff_subject, expires_at)
		 VALUES ('a3000000-0000-0000-0000-000000000007', 'a2000000-0000-0000-0000-000000000002', 'empty@example.com', 'empty-subject-hash', '', NOW() + INTERVAL '7 days')`, "organization_invites_one_inviter_chk"},
		{"empty provision key", `INSERT INTO organization_provisions (idempotency_key, org_id, owner_email) VALUES ('', 'a2000000-0000-0000-0000-000000000002', 'owner@example.com')`, "organization_provisions_idempotency_key_check"},
		{"provision without an owner target", `INSERT INTO organization_provisions (idempotency_key, org_id) VALUES ('provision-no-owner', 'a2000000-0000-0000-0000-000000000002')`, "organization_provisions_one_owner_chk"},
		{"provision with two owner targets", `INSERT INTO organization_provisions (idempotency_key, org_id, owner_email, owner_phone) VALUES ('provision-two-owners', 'a2000000-0000-0000-0000-000000000002', 'owner@example.com', '+989120000004')`, "organization_provisions_one_owner_chk"},
	} {
		if _, err := db.Pool.Exec(ctx, rejected.statement); err == nil || !strings.Contains(err.Error(), rejected.constraint) {
			t.Fatalf("%s: got %v, want a violation of %s", rejected.name, err, rejected.constraint)
		}
	}

	// A staff-issued invitation and a provision key are valid rows of 014.
	for _, statement := range []string{
		`INSERT INTO organization_invites (id, org_id, email, token_hash, inviter_staff_subject, expires_at)
		 VALUES ('a3000000-0000-0000-0000-000000000004', 'a2000000-0000-0000-0000-000000000002',
		         'staff-invitee@example.com', 'staff-token-hash', 'staff-subject-1', NOW() + INTERVAL '7 days')`,
		`INSERT INTO organization_provisions (idempotency_key, org_id, owner_email)
		 VALUES ('provision-key-1', 'a2000000-0000-0000-0000-000000000002', 'owner@example.com')`,
	} {
		if _, err := db.Pool.Exec(ctx, statement); err != nil {
			t.Fatalf("valid row rejected: %v", err)
		}
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO organization_provisions (idempotency_key, org_id, owner_email)
		 VALUES ('provision-key-1', 'a2000000-0000-0000-0000-000000000002', 'owner@example.com')`); err == nil || !strings.Contains(err.Error(), "organization_provisions_pkey") {
		t.Fatalf("duplicate provision key: got %v, want a primary key violation", err)
	}

	// Rolling back deletes the staff-issued invitation, keeps the user-issued one
	// and restores the 013 shape exactly. Migration 015 sits on top, so it goes
	// first.
	rollBackIdentityConstraints(t, ctx, m)
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 018: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 017: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 016: %v", err)
	}
	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("roll back 015: %v", err)
	}
	result, err := m.Down(ctx)
	if err != nil {
		t.Fatalf("roll back 014: %v", err)
	}
	if result.Source.Version != 14 {
		t.Fatalf("rolled back version %d, want 14", result.Source.Version)
	}
	if after := shapeSnapshot(t, ctx, db.Pool, db.Schema); after != beforeShape {
		t.Fatalf("roll back 014 changed the shape:\nbefore: %s\nafter:  %s", beforeShape, after)
	}
	var invites int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM organization_invites`).Scan(&invites); err != nil {
		t.Fatal(err)
	}
	if invites != 1 {
		t.Fatalf("roll back 014 left %d invitations, want only the user-issued one", invites)
	}

	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("reapply 014: %v", err)
	}
	if err := db.Pool.QueryRow(ctx,
		`SELECT status FROM organizations WHERE id = 'a2000000-0000-0000-0000-000000000002'`).Scan(&status); err != nil || status != "active" {
		t.Fatalf("status after reapplying 014 = %q, %v; want active", status, err)
	}
	if current, target, err := m.Version(ctx); err != nil || current != 26 || target != 26 {
		t.Fatalf("version = %d/%d, err=%v, want 26/26", current, target, err)
	}
}

// shapeSnapshot lists the columns, and the constraints other than NOT NULL, of
// the tables migration 014 changes. A rollback must restore it exactly.
func shapeSnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool, schema string) string {
	t.Helper()
	const columns = `
		SELECT table_name || '.' || column_name || ':' || is_nullable || ':' || data_type || ':' || COALESCE(column_default, '')
		FROM information_schema.columns
		WHERE table_schema = $1
		  AND table_name IN ('organizations', 'organization_invites', 'organization_provisions')
		ORDER BY table_name, column_name`
	const constraints = `
		SELECT cl.relname || '.' || c.conname || ':' || c.contype::text
		FROM pg_constraint c
		JOIN pg_class cl ON cl.oid = c.conrelid
		JOIN pg_namespace n ON n.oid = cl.relnamespace
		WHERE n.nspname = $1
		  AND cl.relname IN ('organizations', 'organization_invites', 'organization_provisions')
		  AND c.contype <> 'n'
		ORDER BY 1`
	return queryLines(t, ctx, pool, columns, schema) + "\n--\n" + queryLines(t, ctx, pool, constraints, schema)
}

// queryLines returns the single text column of query, one row per line.
func queryLines(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query, schema string) string {
	t.Helper()
	rows, err := pool.Query(ctx, query, schema)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

// TestAdoptionWithEmptyLegacyHistoryRunsLaterMigrations covers the old
// runner's other adoption state: schema_migrations exists but is empty while
// the users table is there. Adoption marks only the versions the old runner
// knew (001 to 013); 014 and later must still run, including the schema move.
func TestAdoptionWithEmptyLegacyHistoryRunsLaterMigrations(t *testing.T) {
	db := testutil.OpenPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	applyLegacyRunner(t, ctx, db.Pool)
	insertLegacyData(t, ctx, db.Pool)
	if _, err := db.Pool.Exec(ctx, `DELETE FROM schema_migrations`); err != nil {
		t.Fatalf("empty legacy history: %v", err)
	}

	m, err := Open(db.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()

	results, err := m.Up(ctx)
	if err != nil {
		t.Fatalf("adopt legacy database with empty history: %v", err)
	}
	assertAppliedVersions(t, results, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26)

	var inIdentity bool
	if err := db.Pool.QueryRow(ctx, `SELECT to_regclass('identity.users') IS NOT NULL`).Scan(&inIdentity); err != nil {
		t.Fatal(err)
	}
	if !inIdentity {
		t.Fatal("users was not moved to identity: adoption skipped migration 024")
	}
}
