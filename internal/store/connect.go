package store

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/passzit/internal/auth"
)

// FullZit connections (CONNECT v1) and their service users. A service user
// is no user: it has its own tables, so no list, count, group or sign-in
// can ever take it for a person.

// ServiceTokenPrefix starts every token of a service user.
const ServiceTokenPrefix = "pzs_"

// connectCodeLife is how long a code between Allow and the exchange works.
const connectCodeLife = 2 * time.Minute

// connectLock serializes everything that changes connections, their codes
// or the admin tokens of a person; giving a vault to a service user holds
// it shared. It comes after lockAdmins and before every row lock.
const connectLock = 8821337912

// ErrConnectCode is the one answer to every wrong exchange.
var ErrConnectCode = errors.New("the code is not valid")

func lockConnections(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(connectLock))
	return err
}

// KeyInUse tells who has a public key already: the host of another
// connection than the one of origin, or a person ("" and true).
func (s *Store) KeyInUse(ctx context.Context, publicKey, origin string) (host string, used bool, err error) {
	err = s.db.QueryRow(ctx, `SELECT c.host FROM service_users v JOIN connections c ON c.id=v.connection_id WHERE v.public_key=$1 AND c.origin<>$2`, publicKey, origin).Scan(&host)
	if err == nil || !errors.Is(err, pgx.ErrNoRows) {
		return host, err == nil, err
	}
	err = s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE public_key=$1)`, publicKey).Scan(&used)
	return "", used, err
}

func hashServiceToken(tok string) string { return auth.HashToken("service-token", tok) }
func hashConnectCode(code string) string { return auth.HashToken("connect-code", code) }

// PublicKeyOK checks a raw X25519 public key: 32 bytes that give a usable
// shared secret (a point of small order would make every sealed key
// readable by anyone).
func PublicKeyOK(b64 string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return false
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return false
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return false
	}
	_, err = eph.ECDH(pub)
	return err == nil
}

// ConnectRequest is what an administrator allowed.
type ConnectRequest struct {
	Approver    int64
	RedirectURI string
	Origin      string
	Host        string
	Challenge   string
	// PublicKey is the key FullZit named; Vaults: it may be given vaults.
	PublicKey string
	Vaults    bool
	// Days is how long the tokens are valid.
	Days int
}

// NewConnectCode stores an allowed request and returns its one-time code.
// Nothing else changes before the exchange.
func (s *Store) NewConnectCode(ctx context.Context, q ConnectRequest) (string, error) {
	if q.Origin == "" || q.RedirectURI == "" || q.Challenge == "" || q.Days < 1 || q.Vaults && !PublicKeyOK(q.PublicKey) {
		return "", errors.New("incomplete connect request")
	}
	code := auth.RandomToken(32)
	now := s.now()
	if _, err := s.db.Exec(ctx, `DELETE FROM connect_codes WHERE expires_at < $1`, now.Add(-time.Hour)); err != nil {
		return "", err
	}
	_, err := s.db.Exec(ctx, `INSERT INTO connect_codes(code_hash, approver, redirect_uri, origin, host, challenge, public_key, vaults, days, created_at, expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, hashConnectCode(code), q.Approver, q.RedirectURI, q.Origin, q.Host, q.Challenge, q.PublicKey, q.Vaults, q.Days, now, now.Add(connectCodeLife))
	return code, err
}

// Exchange is a finished exchange. The tokens are returned once.
type Exchange struct {
	Origin, Host string
	Approver     string // e-mail address
	ReadToken    string
	ServiceToken string // "" without vaults
	ServiceID    int64
	PublicKey    string
	ExpiresAt    time.Time
	// New: this address was not connected before.
	New bool
	// ServiceEnded: a former service user ended; Vaults it had need a new key.
	ServiceEnded bool
	Vaults       int
}

// ExchangeConnectCode turns a code into tokens. Everything wrong is
// ErrConnectCode. A code used twice within its life also ends the
// connection it made (somebody else has it too): ended names its host.
func (s *Store) ExchangeConnectCode(ctx context.Context, code, verifier, redirectURI, publicKey, ip string) (x *Exchange, ended string, err error) {
	h := hashConnectCode(code)
	// an unknown code takes no lock: anybody may send one
	var known bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM connect_codes WHERE code_hash=$1)`, h).Scan(&known); err != nil {
		return nil, "", err
	}
	if !known {
		return nil, "", ErrConnectCode
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback(ctx)
	// as for every change of accounts: a demotion or a new password of the
	// approver at the same moment comes before or after, never in between
	if err := lockAdmins(ctx, tx); err != nil {
		return nil, "", err
	}
	if err := lockConnections(ctx, tx); err != nil {
		return nil, "", err
	}
	var q ConnectRequest
	var expires time.Time
	var used *time.Time
	var made *int64
	err = tx.QueryRow(ctx, `SELECT approver, redirect_uri, origin, host, challenge, public_key, vaults, days, expires_at, used_at, connection_id FROM connect_codes WHERE code_hash=$1 FOR UPDATE`, h).
		Scan(&q.Approver, &q.RedirectURI, &q.Origin, &q.Host, &q.Challenge, &q.PublicKey, &q.Vaults, &q.Days, &expires, &used, &made)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrConnectCode
	}
	if err != nil {
		return nil, "", err
	}
	now := s.now()
	if !now.Before(expires) {
		return nil, "", ErrConnectCode
	}
	if used != nil {
		if made == nil {
			return nil, "", ErrConnectCode
		}
		c, err := s.endConnection(ctx, tx, *made)
		if err != nil {
			return nil, "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, "", err
		}
		return nil, c.Host, ErrConnectCode
	}
	sum := sha256.Sum256([]byte(verifier))
	same := func(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
	if !same(base64.RawURLEncoding.EncodeToString(sum[:]), q.Challenge) || !same(redirectURI, q.RedirectURI) || !same(publicKey, q.PublicKey) {
		return nil, "", ErrConnectCode
	}
	x = &Exchange{Origin: q.Origin, Host: q.Host, ExpiresAt: now.AddDate(0, 0, q.Days)}
	err = tx.QueryRow(ctx, `SELECT email FROM users WHERE id=$1 AND role='admin' AND NOT disabled`, q.Approver).Scan(&x.Approver)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrConnectCode
	}
	if err != nil {
		return nil, "", err
	}
	// the connection of this address, or a new one
	var conn int64
	var tokenID *int64
	err = tx.QueryRow(ctx, `SELECT id, token_id FROM connections WHERE origin=$1 FOR UPDATE`, q.Origin).Scan(&conn, &tokenID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		x.New = true
		err = tx.QueryRow(ctx, `INSERT INTO connections(origin, host, approved_by, created_at, updated_at) VALUES($1,$2,$3,$4,$4) RETURNING id`, q.Origin, q.Host, x.Approver, now).Scan(&conn)
	case err == nil:
		_, err = tx.Exec(ctx, `UPDATE connections SET approved_by=$2, updated_at=$3 WHERE id=$1`, conn, x.Approver, now)
	}
	if err != nil {
		return nil, "", err
	}
	// the read token: the same record with a new secret, or a new record
	x.ReadToken = AdminTokenPrefix + auth.RandomToken(32)
	name, prefix, ips := "FullZit "+q.Host, x.ReadToken[:len(AdminTokenPrefix)+6], []string{ip}
	if tokenID != nil {
		_, err = tx.Exec(ctx, `UPDATE admin_tokens SET name=$2, token_hash=$3, prefix=$4, scopes='{read}', allowed_ips=$5, created_by=$6, created_at=$7, expires_at=$8,
			last_used_at=NULL, last_used_ip='', revoked_at=NULL WHERE id=$1`, *tokenID, name, hashAdminToken(x.ReadToken), prefix, ips, q.Approver, now, x.ExpiresAt)
	} else {
		var id int64
		if err = tx.QueryRow(ctx, `INSERT INTO admin_tokens(name, token_hash, prefix, scopes, allowed_ips, created_by, created_at, expires_at) VALUES($1,$2,$3,'{read}',$4,$5,$6,$7) RETURNING id`,
			name, hashAdminToken(x.ReadToken), prefix, ips, q.Approver, now, x.ExpiresAt).Scan(&id); err == nil {
			_, err = tx.Exec(ctx, `UPDATE connections SET token_id=$2 WHERE id=$1`, conn, id)
		}
	}
	if err != nil {
		return nil, "", err
	}
	if err := s.exchangeService(ctx, tx, conn, name, q, x); err != nil {
		return nil, "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE connect_codes SET used_at=$2, connection_id=$3 WHERE code_hash=$1`, h, now, conn); err != nil {
		return nil, "", err
	}
	return x, "", tx.Commit(ctx)
}

// exchangeService makes, renews or ends the service user of a connection.
func (s *Store) exchangeService(ctx context.Context, tx pgx.Tx, conn int64, name string, q ConnectRequest, x *Exchange) error {
	var id int64
	var key string
	err := tx.QueryRow(ctx, `SELECT id, public_key FROM service_users WHERE connection_id=$1 FOR UPDATE`, conn).Scan(&id, &key)
	have := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if have && (!q.Vaults || key != q.PublicKey) {
		// another key, or no vaults any more
		if x.Vaults, err = dropService(ctx, tx, id); err != nil {
			return err
		}
		x.ServiceEnded, have = true, false
	}
	if !q.Vaults {
		return nil
	}
	x.PublicKey = q.PublicKey
	x.ServiceToken = ServiceTokenPrefix + auth.RandomToken(32)
	if have {
		x.ServiceID = id
		_, err := tx.Exec(ctx, `UPDATE service_users SET name=$2, token_hash=$3, last_used_at=NULL, last_used_ip='' WHERE id=$1`, id, name, hashServiceToken(x.ServiceToken))
		return err
	}
	// a key that belongs to a person or to another connection
	var taken bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE public_key=$1) OR EXISTS(SELECT 1 FROM service_users WHERE public_key=$1)`, q.PublicKey).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return ErrConnectCode
	}
	return tx.QueryRow(ctx, `INSERT INTO service_users(connection_id, name, public_key, token_hash, created_at) VALUES($1,$2,$3,$4,$5) RETURNING id`,
		conn, name, q.PublicKey, hashServiceToken(x.ServiceToken), s.now()).Scan(&x.ServiceID)
}

// dropService removes a service user; it knew the keys of its vaults, so
// they need new ones. It returns their number.
func dropService(ctx context.Context, tx pgx.Tx, id int64) (int, error) {
	rows, err := tx.Query(ctx, `SELECT vault_id::text FROM service_members WHERE service_id=$1`, id)
	if err != nil {
		return 0, err
	}
	vaults, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	if err := lockVaults(ctx, tx, vaults); err != nil {
		return 0, err
	}
	rows, err = tx.Query(ctx, `DELETE FROM service_members WHERE service_id=$1 RETURNING vault_id::text`, id)
	if err != nil {
		return 0, err
	}
	if vaults, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return 0, err
	}
	for _, v := range vaults {
		if err := markRotation(ctx, tx, v); err != nil {
			return 0, err
		}
	}
	_, err = tx.Exec(ctx, `DELETE FROM service_users WHERE id=$1`, id)
	return len(vaults), err
}

// markRotation asks the managers of a vault for a new key.
func markRotation(ctx context.Context, tx pgx.Tx, vaultID string) error {
	if _, err := tx.Exec(ctx, `UPDATE vaults SET needs_rotation=true, revision=pz_rev() WHERE id=$1`, vaultID); err != nil {
		return err
	}
	ids, err := vaultMemberIDs(ctx, tx, vaultID)
	if err != nil {
		return err
	}
	return touchUsers(ctx, tx, ids)
}

// Connection is a connected console, for the settings page.
type Connection struct {
	ID         int64
	Origin     string
	Host       string
	ApprovedBy string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	// Token is the read token (nil: removed; connect again).
	Token *AdminToken
	// Service: it may be given vaults; Vaults it has now.
	Service        bool
	Vaults         int
	PublicKey      string
	ServiceUsedAt  *time.Time
	ServiceUsedIP  string
	ServiceID      int64
	VaultsAffected int // filled by EndConnection
}

// Valid tells whether the tokens of the connection work now.
func (c *Connection) Valid(now time.Time) bool {
	return c.Token != nil && c.Token.RevokedAt == nil && c.Token.OwnerActive && !c.Token.Expired(now)
}

// LastUsed is the last use of either token.
func (c *Connection) LastUsed() *time.Time {
	var t *time.Time
	if c.Token != nil {
		t = c.Token.LastUsedAt
	}
	if c.ServiceUsedAt != nil && (t == nil || c.ServiceUsedAt.After(*t)) {
		t = c.ServiceUsedAt
	}
	return t
}

func (s *Store) connections(ctx context.Context, q pgxQuerier, where string, args ...any) ([]Connection, error) {
	rows, err := q.Query(ctx, `SELECT c.id, c.origin, c.host, c.approved_by, c.created_at, c.updated_at, c.token_id,
		COALESCE(v.id, 0), COALESCE(v.public_key, ''), v.last_used_at, COALESCE(v.last_used_ip, ''), (SELECT count(*) FROM service_members m WHERE m.service_id=v.id)
		FROM connections c LEFT JOIN service_users v ON v.connection_id=c.id `+where+` ORDER BY c.host, c.id`, args...)
	if err != nil {
		return nil, err
	}
	var ids []int64
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Connection, error) {
		var c Connection
		var tok *int64
		err := r.Scan(&c.ID, &c.Origin, &c.Host, &c.ApprovedBy, &c.CreatedAt, &c.UpdatedAt, &tok, &c.ServiceID, &c.PublicKey, &c.ServiceUsedAt, &c.ServiceUsedIP, &c.Vaults)
		c.Service = c.ServiceID != 0
		if tok != nil {
			c.Token = &AdminToken{ID: *tok}
			ids = append(ids, *tok)
		}
		return c, err
	})
	if err != nil || len(ids) == 0 {
		return list, err
	}
	rows, err = q.Query(ctx, `SELECT `+adminTokenCols+` FROM admin_tokens t JOIN users u ON u.id=t.created_by WHERE t.id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	toks, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*AdminToken, error) { return scanAdminToken(r) })
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Token == nil {
			continue
		}
		id := list[i].Token.ID
		list[i].Token = nil
		for _, t := range toks {
			if t.ID == id {
				list[i].Token = t
			}
		}
	}
	return list, nil
}

// pgxQuerier is the pool or a transaction.
type pgxQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Connections lists the connected consoles.
func (s *Store) Connections(ctx context.Context) ([]Connection, error) {
	return s.connections(ctx, s.db, "")
}

// ConnectionByOrigin finds the connection of an address (ErrNotFound: this
// console does not know it).
func (s *Store) ConnectionByOrigin(ctx context.Context, origin string) (*Connection, error) {
	return one(s.connections(ctx, s.db, "WHERE c.origin=$1", origin))
}

// ConnectionByToken finds the connection a read token belongs to
// (ErrNotFound for tokens made by hand).
func (s *Store) ConnectionByToken(ctx context.Context, tokenID int64) (*Connection, error) {
	return one(s.connections(ctx, s.db, "WHERE c.token_id=$1", tokenID))
}

func one(list []Connection, err error) (*Connection, error) {
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, ErrNotFound
	}
	return &list[0], nil
}

// EndConnection ends a connection: both tokens and the service user.
func (s *Store) EndConnection(ctx context.Context, id int64) (*Connection, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if err := lockConnections(ctx, tx); err != nil {
		return nil, err
	}
	c, err := s.endConnection(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	return c, tx.Commit(ctx)
}

func (s *Store) endConnection(ctx context.Context, tx pgx.Tx, id int64) (*Connection, error) {
	c, err := one(s.connections(ctx, tx, "WHERE c.id=$1", id))
	if err != nil {
		return nil, err
	}
	if c.Service {
		if c.VaultsAffected, err = dropService(ctx, tx, c.ServiceID); err != nil {
			return nil, err
		}
	}
	if c.Token != nil {
		if _, err := tx.Exec(ctx, `UPDATE admin_tokens SET revoked_at=$2 WHERE id=$1 AND revoked_at IS NULL`, c.Token.ID, s.now()); err != nil {
			return nil, err
		}
	}
	// also what was allowed but not exchanged yet
	if _, err := tx.Exec(ctx, `DELETE FROM connect_codes WHERE origin=$1`, c.Origin); err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `DELETE FROM connections WHERE id=$1`, id)
	return c, err
}

// ---- the service user's side

// ServiceUser is a service user found by its token, with the read token of
// its connection: that one decides validity, end and allowed addresses.
type ServiceUser struct {
	ID         int64
	Name       string
	LastUsedAt *time.Time
	LastUsedIP string
	Token      AdminToken
}

// ServiceByToken finds a service user (ErrNotFound: unknown token, or its
// connection has no read token any more).
func (s *Store) ServiceByToken(ctx context.Context, tok string) (*ServiceUser, error) {
	if len(tok) < len(ServiceTokenPrefix) || tok[:len(ServiceTokenPrefix)] != ServiceTokenPrefix {
		return nil, ErrNotFound
	}
	v := &ServiceUser{}
	var tokenID int64
	err := s.db.QueryRow(ctx, `SELECT v.id, v.name, v.last_used_at, v.last_used_ip, c.token_id FROM service_users v JOIN connections c ON c.id=v.connection_id
		WHERE v.token_hash=$1 AND c.token_id IS NOT NULL`, hashServiceToken(tok)).Scan(&v.ID, &v.Name, &v.LastUsedAt, &v.LastUsedIP, &tokenID)
	if err != nil {
		return nil, notFound(err)
	}
	t, err := scanAdminToken(s.db.QueryRow(ctx, `SELECT `+adminTokenCols+` FROM admin_tokens t JOIN users u ON u.id=t.created_by WHERE t.id=$1`, tokenID))
	if err != nil {
		return nil, notFound(err)
	}
	v.Token = *t
	return v, nil
}

// TouchService records the last use (at most once a minute).
func (s *Store) TouchService(ctx context.Context, v *ServiceUser, ip string) error {
	now := s.now()
	if v.LastUsedAt != nil && now.Sub(*v.LastUsedAt) < time.Minute && v.LastUsedIP == ip {
		return nil
	}
	_, err := s.db.Exec(ctx, `UPDATE service_users SET last_used_at=$2, last_used_ip=$3 WHERE id=$1`, v.ID, now, ip)
	return err
}

// ServiceVault is a vault as its service user gets it.
type ServiceVault struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"` // sealed with the vault key
	WrappedKey string     `json:"wrapped_key"`
	KeyVersion int        `json:"key_version"`
	UpdatedAt  time.Time  `json:"updated_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
}

// ServiceVaults lists the vaults given to a service user.
func (s *Store) ServiceVaults(ctx context.Context, service int64) ([]ServiceVault, error) {
	rows, err := s.db.Query(ctx, `SELECT v.id::text, v.data, m.wrapped_key, v.key_version, m.updated_at, m.expires_at FROM service_members m
		JOIN vaults v ON v.id=m.vault_id AND v.kind='shared' WHERE m.service_id=$1 AND (m.expires_at IS NULL OR m.expires_at > $2) ORDER BY v.created_at, v.id`, service, s.now())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ServiceVault, error) {
		var v ServiceVault
		err := r.Scan(&v.ID, &v.Name, &v.WrappedKey, &v.KeyVersion, &v.UpdatedAt, &v.ExpiresAt)
		return v, err
	})
}

// ServiceItem is a sealed item as a service user gets it.
type ServiceItem struct {
	ID        string    `json:"id"`
	Revision  int64     `json:"revision"`
	Data      string    `json:"data"`
	UpdatedAt time.Time `json:"updated_at"`
}

const serviceItems = `SELECT i.id::text, i.revision, i.data, i.updated_at FROM items i
	JOIN vaults v ON v.id=i.vault_id AND v.kind='shared'
	JOIN service_members m ON m.vault_id=i.vault_id AND m.service_id=$1 AND (m.expires_at IS NULL OR m.expires_at > $3)
	WHERE i.vault_id=$2 AND i.deleted_at IS NULL`

func scanServiceItem(r pgx.CollectableRow) (ServiceItem, error) {
	var it ServiceItem
	err := r.Scan(&it.ID, &it.Revision, &it.Data, &it.UpdatedAt)
	return it, err
}

// ServiceListVault records that a service user gets all items of a vault,
// at every one of them for the managers (it can open what it gets), before
// EachServiceItem returns them. ErrNotFound: it may not read the vault now.
func (s *Store) ServiceListVault(ctx context.Context, v *ServiceUser, vaultID, ip, purpose string) error {
	if !ValidID(vaultID) {
		return ErrNotFound
	}
	var ok bool
	now := s.now()
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM service_members m JOIN vaults v ON v.id=m.vault_id AND v.kind='shared'
		WHERE m.vault_id=$1 AND m.service_id=$2 AND (m.expires_at IS NULL OR m.expires_at > $3))`, vaultID, v.ID, now).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	_, err := s.db.Exec(ctx, `INSERT INTO item_access(item_id, vault_id, email, action, ip, via, at, purpose)
		SELECT id, vault_id, $2, 'listed', $3, 'service', $4, $5 FROM items WHERE vault_id=$1 AND deleted_at IS NULL`, vaultID, v.Name, ip, now, purpose)
	return err
}

// EachServiceItem calls fn with every item of a vault (not the trash)
// without holding them all in memory.
func (s *Store) EachServiceItem(ctx context.Context, service int64, vaultID string, fn func(ServiceItem) error) error {
	rows, err := s.db.Query(ctx, serviceItems+` ORDER BY i.id`, service, vaultID, s.now())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		it, err := scanServiceItem(rows)
		if err != nil {
			return err
		}
		if err := fn(it); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ServiceItem returns one item and records the use for the managers of the
// vault, both or neither: a read nobody can see later is not answered.
func (s *Store) ServiceItem(ctx context.Context, v *ServiceUser, vaultID, itemID, ip, purpose string) (*ServiceItem, error) {
	if !ValidID(vaultID) || !ValidID(itemID) {
		return nil, ErrNotFound
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, serviceItems+` AND i.id=$4`, v.ID, vaultID, s.now(), itemID)
	if err != nil {
		return nil, err
	}
	it, err := pgx.CollectOneRow(rows, scanServiceItem)
	if err != nil {
		return nil, notFound(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO item_access(item_id, vault_id, email, action, ip, via, at, purpose) VALUES($1,$2,$3,'read',$4,'service',$5,$6)`,
		itemID, vaultID, v.Name, ip, s.now(), purpose); err != nil {
		return nil, err
	}
	return &it, tx.Commit(ctx)
}

// ---- the managers' side

// VaultService is a service user as the managers and members of a vault see it.
type VaultService struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	PublicKey string     `json:"public_key"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	AddedBy   string     `json:"added_by,omitempty"`
}

func scanVaultService(r pgx.CollectableRow) (VaultService, error) {
	var v VaultService
	err := r.Scan(&v.ID, &v.Name, &v.PublicKey, &v.ExpiresAt, &v.AddedBy)
	return v, err
}

// VaultServices lists the service users that may read a vault (the caller
// checked that the user is a member).
func (s *Store) VaultServices(ctx context.Context, vaultID string) ([]VaultService, error) {
	rows, err := s.db.Query(ctx, `SELECT v.id, v.name, v.public_key, m.expires_at, m.added_by FROM service_members m JOIN service_users v ON v.id=m.service_id
		WHERE m.vault_id=$1 AND (m.expires_at IS NULL OR m.expires_at > $2) ORDER BY v.name, v.id`, vaultID, s.now())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanVaultService)
}

// Services lists the service users vaults can be given to.
func (s *Store) Services(ctx context.Context) ([]VaultService, error) {
	rows, err := s.db.Query(ctx, `SELECT id, name, public_key, NULL::timestamptz, '' FROM service_users ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanVaultService)
}

// ServiceSeen is the access of a service user as a manager saw it.
type ServiceSeen struct {
	ExpiresAt *time.Time `json:"expires_at"`
}

// ServiceChange gives a service user a vault, or changes when that ends.
type ServiceChange struct {
	ServiceID  int64      `json:"service_id"`
	WrappedKey string     `json:"wrapped_key,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	// Seen is the end it had when the change was made (ErrStale when it is
	// another one by now); clients before 0.9.23 send none.
	Seen *ServiceSeen `json:"seen,omitempty"`
	// PublicKey is the key the vault key was sealed to, KeyVersion the
	// version of the vault key: both must still be the current ones.
	PublicKey  string `json:"public_key,omitempty"`
	KeyVersion *int   `json:"key_version,omitempty"`
}

// PutVaultService gives a service user read access to a shared vault. The
// actor must manage it; a limited manager gives access only until their
// own rights end.
func (s *Store) PutVaultService(ctx context.Context, actor int64, actorName, vaultID string, c ServiceChange) (name string, added bool, err error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback(ctx)
	// against the end of the service user: it either sees this vault (and
	// marks it for a new key) or this change finds no service user
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, int64(connectLock)); err != nil {
		return "", false, err
	}
	now := s.now()
	end, err := requireManage(ctx, tx, vaultID, actor, now)
	if err != nil {
		return "", false, err
	}
	if c.ExpiresAt != nil && !c.ExpiresAt.After(now) {
		return "", false, errors.New("the end of the access must be in the future")
	}
	exp := c.ExpiresAt
	if end != nil && (exp == nil || exp.After(*end)) {
		exp = end
	}
	var key string
	if err := tx.QueryRow(ctx, `SELECT name, public_key FROM service_users WHERE id=$1 FOR SHARE`, c.ServiceID).Scan(&name, &key); err != nil {
		return "", false, notFound(err)
	}
	if c.WrappedKey == "" {
		var old *time.Time
		if err := tx.QueryRow(ctx, `SELECT expires_at FROM service_members WHERE vault_id=$1 AND service_id=$2`, vaultID, c.ServiceID).Scan(&old); err != nil {
			return "", false, notFound(err)
		}
		if old != nil && !old.After(now) {
			return "", false, ErrNotFound // ended: it needs the key again
		}
		if c.Seen != nil && !sameTime(c.Seen.ExpiresAt, old) {
			return "", false, ErrStale
		}
		if _, err := tx.Exec(ctx, `UPDATE service_members SET expires_at=$3 WHERE vault_id=$1 AND service_id=$2`, vaultID, c.ServiceID, exp); err != nil {
			return "", false, err
		}
		return name, false, tx.Commit(ctx)
	}
	if !SealedToOK(c.WrappedKey, 512) || c.KeyVersion == nil {
		return "", false, errors.New("the vault key for the service is missing")
	}
	if c.PublicKey != key {
		return "", false, ErrStale
	}
	if err := checkKeyVersion(ctx, tx, vaultID, c.KeyVersion); err != nil {
		return "", false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO service_members(vault_id, service_id, wrapped_key, expires_at, added_by, created_at, updated_at) VALUES($1,$2,$3,$4,$5,$6,$6)
		ON CONFLICT (vault_id, service_id) DO UPDATE SET wrapped_key=EXCLUDED.wrapped_key, expires_at=EXCLUDED.expires_at, added_by=EXCLUDED.added_by, updated_at=EXCLUDED.updated_at`,
		vaultID, c.ServiceID, c.WrappedKey, exp, actorName, now); err != nil {
		return "", false, err
	}
	return name, true, tx.Commit(ctx)
}

// RemoveVaultService takes a vault away from a service user; the vault
// needs a new key.
func (s *Store) RemoveVaultService(ctx context.Context, actor int64, vaultID string, service int64) (string, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err := requireManage(ctx, tx, vaultID, actor, s.now()); err != nil {
		return "", err
	}
	var name string
	if err := tx.QueryRow(ctx, `DELETE FROM service_members m USING service_users v WHERE v.id=m.service_id AND m.vault_id=$1 AND m.service_id=$2 RETURNING v.name`, vaultID, service).Scan(&name); err != nil {
		return "", notFound(err)
	}
	if err := markRotation(ctx, tx, vaultID); err != nil {
		return "", err
	}
	return name, tx.Commit(ctx)
}

// rotateServices seals the new key of a vault to its service users: the
// rotation must name exactly those (ErrStale otherwise, also from a page
// that does not know them yet).
func (s *Store) rotateServices(ctx context.Context, tx pgx.Tx, vaultID string, sealed map[int64]string) error {
	now := s.now()
	if _, err := tx.Exec(ctx, `DELETE FROM service_members WHERE vault_id=$1 AND expires_at <= $2`, vaultID, now); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT service_id FROM service_members WHERE vault_id=$1`, vaultID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	if len(ids) != len(sealed) {
		return ErrStale
	}
	for _, id := range ids {
		k, ok := sealed[id]
		if !ok {
			return ErrStale
		}
		if !SealedToOK(k, 512) {
			return errors.New("invalid service key")
		}
		if _, err := tx.Exec(ctx, `UPDATE service_members SET wrapped_key=$3, updated_at=$4 WHERE vault_id=$1 AND service_id=$2`, vaultID, id, k, now); err != nil {
			return err
		}
	}
	return nil
}

// expireServices ends time-limited access of service users.
func (s *Store) expireServices(ctx context.Context) (int, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT DISTINCT vault_id::text FROM service_members WHERE expires_at <= $1`, s.now())
	if err != nil {
		return 0, err
	}
	vaults, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(vaults) == 0 {
		return 0, err
	}
	if err := lockVaults(ctx, tx, vaults); err != nil {
		return 0, err
	}
	n := 0
	for _, v := range vaults {
		tag, err := tx.Exec(ctx, `DELETE FROM service_members WHERE vault_id=$1 AND expires_at <= $2`, v, s.now())
		if err != nil {
			return 0, err
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		n += int(tag.RowsAffected())
		if err := markRotation(ctx, tx, v); err != nil {
			return 0, err
		}
	}
	return n, tx.Commit(ctx)
}
