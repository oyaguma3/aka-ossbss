package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/login"
)

// 顧客の入口の試験のための、偽の DB の残り（招待、パスワード＋確認コード、試行と締め出し、途中の状態）と、数えるハッシュの部品。
// 動きは internal/db の本物（結合の試験がある）に合わせる。

type fakeLock struct {
	unit, subject string
	until         time.Time
}

// fakeLoginState は fakeDB が持つ顧客の入口の状態。
type fakeLoginState struct {
	invites   map[string]*db.Invite
	passwords map[int64]*db.PasswordCred
	flows     map[string]db.LoginFlow
	attempts  []db.LoginAttempt
	locks     []fakeLock
	lastLogin map[int64]string
	nextID    int64
	// passkeys は利用者ごとのパスキー、handles は userHandle（必要になったときに作る）。
	passkeys map[int64][]db.Passkey
	handles  map[int64][]byte
}

func newFakeLoginState() *fakeLoginState {
	return &fakeLoginState{invites: map[string]*db.Invite{}, passwords: map[int64]*db.PasswordCred{}, flows: map[string]db.LoginFlow{},
		lastLogin: map[int64]string{}, nextID: 1000, passkeys: map[int64][]db.Passkey{}, handles: map[int64][]byte{}}
}

// accountID は ID のアカウントを返す（ロックを持って呼ぶ）。
func (f *fakeDB) accountID(id int64) (db.Account, bool) {
	for _, a := range f.accounts {
		if a.ID == id {
			return f.withTenantName(a), true
		}
	}
	return db.Account{}, false
}

func (f *fakeDB) dropSessions(account int64, kind string) int64 {
	var n int64
	for k, s := range f.loginSessions {
		if s.AccountID == account && (kind == "" || s.Kind == kind) {
			delete(f.loginSessions, k)
			n++
		}
	}
	return n
}

func (f *fakeDB) dropFlows(account int64) {
	for k, fl := range f.login.flows {
		if fl.AccountID == account {
			delete(f.login.flows, k)
		}
	}
}

func (f *fakeDB) addSession(c db.LoginSessionCreate) int64 {
	f.login.nextID++
	f.loginSessions[hex.EncodeToString(c.TokenHash)] = &fakeLoginSession{email: f.emailByID(c.AccountID), LoginSession: db.LoginSession{
		ID: f.login.nextID, AccountID: c.AccountID, Kind: c.Kind, Method: c.Method, CreatedAt: c.Now, VerifiedAt: c.Now, LastSeenAt: c.Now,
		ExpiresAt: c.ExpiresAt, Remote: c.Remote, UserAgent: c.UserAgent}}
	return f.login.nextID
}

func (f *fakeDB) emailByID(id int64) string {
	a, _ := f.accountID(id)
	return a.Email
}

func (f *fakeDB) IssueInvite(_ context.Context, i db.InviteIssue) (db.LoginReset, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return db.LoginReset{}, f.err
	}
	a, ok := f.accountID(i.AccountID)
	switch {
	case !ok:
		return db.LoginReset{}, db.ErrNotFound
	case !a.Role.TenantScoped():
		return db.LoginReset{}, db.ErrConflict
	}
	var res db.LoginReset
	if _, ok := f.login.passwords[a.ID]; ok {
		res.HadPassword = true
		delete(f.login.passwords, a.ID)
	}
	res.Passkeys = int64(len(f.login.passkeys[a.ID]))
	delete(f.login.passkeys, a.ID)
	res.Sessions = f.dropSessions(a.ID, "")
	f.dropFlows(a.ID)
	for _, inv := range f.login.invites {
		if inv.AccountID == a.ID && inv.UsedAt == nil && inv.RevokedAt == nil {
			inv.RevokedAt = new(i.Now)
			res.Invites++
		}
	}
	f.login.nextID++
	f.login.invites[hex.EncodeToString(i.TokenHash)] = &db.Invite{ID: f.login.nextID, AccountID: a.ID, CreatedBy: i.By, CreatedAt: i.Now, ExpiresAt: i.ExpiresAt}
	return res, nil
}

func (f *fakeDB) InviteByToken(_ context.Context, tokenHash []byte) (db.Invite, db.Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return db.Invite{}, db.Account{}, f.err
	}
	inv, ok := f.login.invites[hex.EncodeToString(tokenHash)]
	if !ok {
		return db.Invite{}, db.Account{}, db.ErrNotFound
	}
	a, _ := f.accountID(inv.AccountID)
	return *inv, a, nil
}

func (f *fakeDB) UseInvite(_ context.Context, tokenHash []byte, s db.LoginSessionCreate) (db.Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return db.Account{}, f.err
	}
	inv, ok := f.login.invites[hex.EncodeToString(tokenHash)]
	if !ok {
		return db.Account{}, db.ErrNotFound
	}
	a, ok := f.accountID(inv.AccountID)
	if !ok || !inv.Usable(s.Now) || a.Disabled || !a.Role.TenantScoped() {
		return db.Account{}, db.ErrNotFound
	}
	inv.UsedAt = new(s.Now)
	f.dropSessions(a.ID, db.SessionEnroll)
	s.AccountID, s.Kind, s.Method = a.ID, db.SessionEnroll, db.MethodInvite
	f.addSession(s)
	return a, nil
}

func (f *fakeDB) passwordOf(a db.Account, ok bool) (db.Account, *db.PasswordCred, error) {
	if f.err != nil {
		return db.Account{}, nil, f.err
	}
	if !ok {
		return db.Account{}, nil, db.ErrNotFound
	}
	if c, ok := f.login.passwords[a.ID]; ok {
		return a, new(*c), nil
	}
	return a, nil, nil
}

func (f *fakeDB) PasswordByEmail(_ context.Context, email string) (db.Account, *db.PasswordCred, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.accounts[email]
	return f.passwordOf(f.withTenantName(a), ok)
}

func (f *fakeDB) PasswordByAccount(_ context.Context, id int64) (db.Account, *db.PasswordCred, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.passwordOf(f.accountID(id))
}

func (f *fakeDB) SetPassword(_ context.Context, p db.PasswordSet) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	if _, ok := f.accountID(p.AccountID); !ok {
		return db.ErrNotFound
	}
	if _, ok := f.login.passwords[p.AccountID]; ok || len(f.login.passkeys[p.AccountID]) > 0 {
		return db.ErrConflict
	}
	f.login.passwords[p.AccountID] = &db.PasswordCred{Hash: p.Hash, TOTPSealed: p.TOTPSealed, TOTPKEKID: p.TOTPKEKID, TOTPLastStep: p.TOTPStep}
	f.dropSessions(p.AccountID, db.SessionEnroll)
	f.dropFlows(p.AccountID)
	return nil
}

func (f *fakeDB) UpdatePasswordHash(_ context.Context, accountID int64, old, new string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c, ok := f.login.passwords[accountID]; ok && c.Hash == old {
		c.Hash = new
	}
	return f.err
}

func (f *fakeDB) FinishLogin(_ context.Context, fin db.LoginFinish) (db.LoginFinished, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return db.LoginFinished{}, f.err
	}
	s := fin.Session
	a, ok := f.accountID(s.AccountID)
	switch {
	case !ok || !a.Role.TenantScoped():
		return db.LoginFinished{}, db.ErrNotFound
	case a.Disabled:
		return db.LoginFinished{}, db.ErrDisabled
	}
	var res db.LoginFinished
	switch s.Method {
	case db.MethodPasswordTOTP:
		c, ok := f.login.passwords[a.ID]
		if !ok || c.TOTPLastStep >= fin.TOTPStep {
			return db.LoginFinished{}, db.ErrReplay
		}
		c.TOTPLastStep = fin.TOTPStep
	case db.MethodPasskey:
		i := slices.IndexFunc(f.login.passkeys[a.ID], func(p db.Passkey) bool { return p.ID == fin.Passkey.ID })
		if i < 0 {
			return db.LoginFinished{}, db.ErrNotFound
		}
		p := &f.login.passkeys[a.ID][i]
		u := fin.Passkey
		if u.SignCount <= p.SignCount && (u.SignCount != 0 || p.SignCount != 0) {
			p.CloneSuspectedCount++
			p.CloneSuspectedAt = new(s.Now)
			res.Clone = &db.PasskeyClone{Stored: p.SignCount, Got: u.SignCount, Count: p.CloneSuspectedCount}
		}
		p.SignCount = max(p.SignCount, u.SignCount)
		p.Flags, p.LastUsedAt = u.Flags, new(s.Now)
	}
	f.login.lastLogin[a.ID] = s.Method
	s.Kind = db.SessionFull
	res.SessionID = f.addSession(s)
	return res, nil
}

// handleOf は利用者の userHandle を返す（ロックを持って呼ぶ）。
func (f *fakeDB) handleOf(id int64) []byte {
	h, ok := f.login.handles[id]
	if !ok {
		sum := sha256.Sum256([]byte("handle-" + strconv.FormatInt(id, 10)))
		h = sum[:]
		f.login.handles[id] = h
	}
	return h
}

func (f *fakeDB) passkeyOwner(a db.Account) db.PasskeyOwner {
	return db.PasskeyOwner{Account: a, UserHandle: f.handleOf(a.ID), Passkeys: slices.Clone(f.login.passkeys[a.ID])}
}

func (f *fakeDB) PasskeyOwner(_ context.Context, accountID int64) (db.PasskeyOwner, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return db.PasskeyOwner{}, f.err
	}
	a, ok := f.accountID(accountID)
	if !ok {
		return db.PasskeyOwner{}, db.ErrNotFound
	}
	return f.passkeyOwner(a), nil
}

func (f *fakeDB) PasskeyOwnerByHandle(_ context.Context, handle []byte) (db.PasskeyOwner, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return db.PasskeyOwner{}, f.err
	}
	for _, a := range f.accounts {
		if bytes.Equal(f.handleOf(a.ID), handle) {
			return f.passkeyOwner(f.withTenantName(a)), nil
		}
	}
	return db.PasskeyOwner{}, db.ErrNotFound
}

func (f *fakeDB) AddPasskey(_ context.Context, add db.PasskeyAdd) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", f.err
	}
	p := add.Passkey
	if _, ok := f.accountID(p.AccountID); !ok {
		return "", db.ErrNotFound
	}
	mine := f.login.passkeys[p.AccountID]
	switch {
	case len(mine) >= db.MaxPasskeys:
		return "", db.ErrLimit
	case add.EndEnroll && (len(mine) > 0 || f.login.passwords[p.AccountID] != nil):
		return "", db.ErrConflict
	}
	for _, list := range f.login.passkeys {
		for _, q := range list {
			if bytes.Equal(q.CredentialID, p.CredentialID) {
				return "", db.ErrConflict
			}
		}
	}
	if p.Name == "" {
		p.Name = "パスキー " + strconv.Itoa(len(mine)+1)
	}
	f.login.nextID++
	p.ID, p.CreatedAt = f.login.nextID, add.Now
	f.login.passkeys[p.AccountID] = append(mine, p)
	if add.EndEnroll {
		f.dropSessions(p.AccountID, db.SessionEnroll)
		f.dropFlows(p.AccountID)
	}
	return p.Name, nil
}

func (f *fakeDB) locked(unit, subject string, now time.Time) bool {
	for _, l := range f.login.locks {
		if l.unit == unit && l.subject == subject && subject != "" && l.until.After(now) {
			return true
		}
	}
	return false
}

func (f *fakeDB) LoginLocks(_ context.Context, email, remote string, now time.Time) (db.LoginLocked, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return db.LoginLocked{Email: f.locked("email", email, now), Remote: f.locked("remote", remote, now)}, f.err
}

// lockIfOver は db.lockIfOver と同じ数え方（窓の内で、前の締め出しが明けた後の失敗だけ）。
func (f *fakeDB) lockIfOver(unit, subject string, now time.Time, rule db.LockRule, counts func(db.LoginAttempt) bool) bool {
	if rule.Max <= 0 || subject == "" || f.locked(unit, subject, now) {
		return false
	}
	from := now.Add(-rule.Window)
	for _, l := range f.login.locks {
		if l.unit == unit && l.subject == subject && l.until.After(from) {
			from = l.until
		}
	}
	n := 0
	for _, a := range f.login.attempts {
		if a.Result == db.AttemptFail && counts(a) && a.Time.After(from) {
			n++
		}
	}
	if n < rule.Max {
		return false
	}
	f.login.locks = append(f.login.locks, fakeLock{unit: unit, subject: subject, until: now.Add(rule.Duration)})
	return true
}

func (f *fakeDB) RecordLoginAttempt(_ context.Context, a db.LoginAttempt, rules db.LockRules) (db.LoginLocked, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return db.LoginLocked{}, f.err
	}
	f.login.attempts = append(f.login.attempts, a)
	if a.Result != db.AttemptFail {
		return db.LoginLocked{}, nil
	}
	forEmail := func(p string) bool { return p == db.AttemptPassword || p == db.AttemptTOTP || p == db.AttemptReauth }
	var l db.LoginLocked
	if forEmail(a.Path) {
		l.Email = f.lockIfOver("email", a.Email, a.Time, rules.Email, func(x db.LoginAttempt) bool { return x.Email == a.Email && forEmail(x.Path) })
	}
	if forEmail(a.Path) || a.Path == db.AttemptInvite {
		l.Remote = f.lockIfOver("remote", a.Remote, a.Time, rules.Remote, func(x db.LoginAttempt) bool {
			return x.Remote == a.Remote && (forEmail(x.Path) || x.Path == db.AttemptInvite)
		})
	}
	return l, nil
}

func (f *fakeDB) PutLoginFlow(_ context.Context, tokenHash []byte, fl db.LoginFlow) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.login.flows[hex.EncodeToString(tokenHash)] = fl
	return nil
}

func (f *fakeDB) TakeLoginFlow(_ context.Context, tokenHash []byte, kind string, now time.Time) (db.LoginFlow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return db.LoginFlow{}, f.err
	}
	k := hex.EncodeToString(tokenHash)
	fl, ok := f.login.flows[k]
	delete(f.login.flows, k)
	if !ok || fl.Kind != kind || !now.Before(fl.ExpiresAt) {
		return db.LoginFlow{}, db.ErrNotFound
	}
	return fl, nil
}

// attemptsOf は、記録した試行のうち result のものの数を返す。
func (f *fakeDB) attemptsOf(result string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, a := range f.login.attempts {
		if a.Result == result {
			n++
		}
	}
	return n
}

// countingHasher は、本物のハッシュの部品（軽い値）を包み、計算の回数を数える（どの失敗の道でも 1 回通すことを確かめる）。
type countingHasher struct {
	*login.Hasher
	verifies, wastes, hashes atomic.Int64
}

func (c *countingHasher) Hash(ctx context.Context, password string) (string, error) {
	c.hashes.Add(1)
	return c.Hasher.Hash(ctx, password)
}

func (c *countingHasher) Verify(ctx context.Context, password, encoded string) (bool, bool, error) {
	c.verifies.Add(1)
	return c.Hasher.Verify(ctx, password, encoded)
}

func (c *countingHasher) Waste(ctx context.Context, password string) error {
	c.wastes.Add(1)
	return c.Hasher.Waste(ctx, password)
}

// checks は、Verify と Waste を合わせた回数（1 回のログインの送信で 1 増えるはず）。
func (c *countingHasher) checks() int64 { return c.verifies.Load() + c.wastes.Load() }
