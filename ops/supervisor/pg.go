package main

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
)

const TABLES = "bots,chat_group_members,chat_groups,events,messages,space_keys,space_members,spaces,threads"

// The user of the run that asked is the account that picked an option. Only the card reader may see
// it, and no other run data.
const runColumns = `"id","spaceId","threadId","botId","userId"`

const psql = `exec psql -X --no-password -Atq --set ON_ERROR_STOP=1 --username="${POSTGRES_USER:-postgres}" --dbname="${POSTGRES_DB:-${POSTGRES_USER:-postgres}}"`

// The same text as reader() in both Python supervisors.
const databaseCheck = `SELECT current_database() WHERE
        EXISTS (SELECT FROM pg_hba_file_rules WHERE type='host' AND auth_method='scram-sha-256')
        AND (SELECT count(*)=3 AND bool_and(relrowsecurity) FROM pg_class
            WHERE relnamespace='public'::regnamespace AND relname IN ('threads','messages','events'))`

var dbName = regexp.MustCompile(`^[0-9a-zA-Z_]+$`)

// container is the Python container(): exactly one container of the rakazo Compose service,
// running the given image.
func (h *Host) container(ctx context.Context, service, image string) (string, error) {
	cid, err := h.serviceContainer(ctx, service)
	if err != nil {
		return "", err
	}
	got, err := h.checked(ctx, "inspect", "--format", "{{.Image}}", cid)
	if err != nil {
		return "", err
	}
	return cid, require(got == image, service+" image")
}

func (h *Host) serviceContainer(ctx context.Context, service string) (string, error) {
	out, err := h.checked(ctx, "ps", "-q", "--filter", "label=com.docker.compose.project=rakazo",
		"--filter", "label=com.docker.compose.service="+service)
	if err != nil {
		return "", err
	}
	ids := strings.Fields(out)
	if len(ids) != 1 {
		return "", errors.New("not one " + service + " container")
	}
	return ids[0], nil
}

func (h *Host) sql(ctx context.Context, pg, query string) (string, error) {
	return h.run(ctx, query, "exec", "--user", "postgres", "-i", pg, "sh", "-eu", "-c", psql)
}

func scramVerifier(password string, salt []byte) (string, error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, 4096, 32)
	if err != nil {
		return "", fmt.Errorf("pbkdf2: %w", err)
	}
	mac := func(msg string) []byte {
		m := hmac.New(sha256.New, salted)
		m.Write([]byte(msg))
		return m.Sum(nil)
	}
	stored := sha256.Sum256(mac("Client Key"))
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$4096:%s$%s:%s", b64(salt), b64(stored[:]), b64(mac("Server Key"))), nil
}

// isoformat is datetime.fromtimestamp(t, UTC).isoformat(): microseconds only when nonzero.
func isoformat(t time.Time) string {
	t = t.UTC()
	if us := t.Nanosecond() / 1000; us != 0 {
		return t.Format("2006-01-02T15:04:05") + fmt.Sprintf(".%06d+00:00", us)
	}
	return t.Format("2006-01-02T15:04:05") + "+00:00"
}

func createRole(reader, verifier, expiry, marker string) string {
	runs := ""
	if reader == cardOrigin.Reader {
		runs = fmt.Sprintf("GRANT SELECT (%s) ON runs TO %s;\n        ", runColumns, reader)
	}
	return fmt.Sprintf(`BEGIN;
        SET LOCAL lock_timeout='3s';
        CREATE ROLE %[1]s LOGIN PASSWORD '%[2]s' VALID UNTIL '%[3]s'
          CONNECTION LIMIT 3 NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
        COMMENT ON ROLE %[1]s IS '%[4]s';
        ALTER ROLE %[1]s SET default_transaction_read_only=on;
        ALTER ROLE %[1]s SET statement_timeout='6s';
        GRANT SELECT ON %[5]s TO %[1]s;
        %[6]sCOMMIT;`, reader, verifier, expiry, marker, TABLES, runs)
}

// readerLogin is reader(): a fresh read-only login that expires in 24 hours, and its URL.
func (h *Host) readerLogin(ctx context.Context, pg, reader, marker string) (string, string, error) {
	db, err := h.sql(ctx, pg, databaseCheck)
	if err != nil || !dbName.MatchString(db) {
		return "", "", errors.New("database check")
	}
	raw, err := h.checked(ctx, "inspect", "--format", "{{json .NetworkSettings.Networks}}", pg)
	if err != nil {
		return "", "", err
	}
	var networks map[string]struct {
		IPAddress string
	}
	if err := json.Unmarshal([]byte(raw), &networks); err != nil || len(networks) != 1 {
		return "", "", errors.New("database network")
	}
	var network, address string
	for name, link := range networks {
		network, address = name, link.IPAddress
	}
	ip := net.ParseIP(address).To4()
	if ip == nil || !ip.IsPrivate() || ip.IsLoopback() {
		return "", "", errors.New("database address")
	}
	driver, err := h.checked(ctx, "network", "inspect", "--format", "{{.Driver}}", network)
	if err != nil || driver != "bridge" {
		return "", "", errors.New("database network driver")
	}
	secret := make([]byte, 32)
	salt := make([]byte, 16)
	if _, err := io.ReadFull(h.Random, secret); err != nil {
		return "", "", fmt.Errorf("random: %w", err)
	}
	if _, err := io.ReadFull(h.Random, salt); err != nil {
		return "", "", fmt.Errorf("random: %w", err)
	}
	password := hex.EncodeToString(secret)
	verifier, err := scramVerifier(password, salt)
	if err != nil {
		return "", "", err
	}
	expiry := isoformat(h.Now().Add(24 * time.Hour))
	if _, err := h.sql(ctx, pg, createRole(reader, verifier, expiry, marker)); err != nil {
		return "", "", errors.New("create reader")
	}
	return network, fmt.Sprintf("postgres://%s:%s@%s:5432/%s", reader, password, ip, db), nil
}

// dropReader removes the login only when its comment names this approval.
func (h *Host) dropReader(ctx context.Context, pg, reader, marker string) error {
	comment, err := h.sql(ctx, pg, fmt.Sprintf(
		"SELECT coalesce(shobj_description(oid,'pg_authid'),'-') FROM pg_roles WHERE rolname='%s'", reader))
	if err != nil {
		return err
	}
	if comment == "" {
		return nil
	}
	if comment != marker {
		return errors.New("reader belongs to another approval")
	}
	if _, err := h.sql(ctx, pg, fmt.Sprintf("ALTER ROLE %s NOLOGIN;", reader)); err != nil {
		return err
	}
	tables := TABLES
	if reader == cardOrigin.Reader {
		tables += ",runs"
	}
	_, err = h.sql(ctx, pg, fmt.Sprintf("BEGIN; REVOKE SELECT ON %s FROM %s; DROP ROLE %s; COMMIT;", tables, reader, reader))
	return err
}
