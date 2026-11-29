package web

import (
	"context"
	"encoding/hex"
	"slices"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/db"
)

// 偽の DB の、手順 ④（再確認・自分の画面・管理者の画面）の口。動きは internal/db の本物に合わせる。

// sessionByID はセッションを ID で返す（ロックを持って呼ぶ）。
func (f *fakeDB) sessionByID(id int64) *fakeLoginSession {
	for _, s := range f.loginSessions {
		if s.ID == id {
			return s
		}
	}
	return nil
}

func (f *fakeDB) markVerified(account, session int64, tokenHash []byte, now time.Time) error {
	for k, s := range f.loginSessions {
		if s.ID != session {
			continue
		}
		if s.AccountID != account || s.Kind != db.SessionFull {
			return db.ErrNotFound
		}
		// トークンを替える（前のクッキーの値では引けなくなる）。
		s.VerifiedAt = now
		delete(f.loginSessions, k)
		f.loginSessions[hex.EncodeToString(tokenHash)] = s
		return nil
	}
	return db.ErrNotFound
}

func (f *fakeDB) dropOthers(account, keep int64) int64 {
	var n int64
	for k, s := range f.loginSessions {
		if s.AccountID == account && s.ID != keep {
			delete(f.loginSessions, k)
			n++
		}
	}
	return n
}

func (f *fakeDB) PasswordReauth(_ context.Context, account, session, step int64, tokenHash []byte, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.login.passwords[account]
	switch {
	case !ok:
		return db.ErrNotFound
	case step <= c.TOTPLastStep:
		return db.ErrReplay
	}
	c.TOTPLastStep = step
	return f.markVerified(account, session, tokenHash, now)
}

func (f *fakeDB) PasskeyReauth(_ context.Context, account, session int64, tokenHash []byte, u db.PasskeyUse, now time.Time) (*db.PasskeyClone, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := slices.IndexFunc(f.login.passkeys[account], func(p db.Passkey) bool { return p.ID == u.ID })
	if i < 0 {
		return nil, db.ErrNotFound
	}
	p := &f.login.passkeys[account][i]
	var clone *db.PasskeyClone
	if u.SignCount <= p.SignCount && (u.SignCount != 0 || p.SignCount != 0) {
		p.CloneSuspectedCount++
		p.CloneSuspectedAt = new(now)
		clone = &db.PasskeyClone{Stored: p.SignCount, Got: u.SignCount, Count: p.CloneSuspectedCount}
	}
	p.SignCount = max(p.SignCount, u.SignCount)
	p.Flags, p.LastUsedAt = u.Flags, new(now)
	return clone, f.markVerified(account, session, tokenHash, now)
}

func (f *fakeDB) ChangePassword(_ context.Context, account int64, hash string, keep int64, _ time.Time) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.login.passwords[account]
	if !ok {
		return 0, db.ErrNotFound
	}
	c.Hash = hash
	return f.dropOthers(account, keep), nil
}

func (f *fakeDB) ReplaceTOTP(_ context.Context, t db.TOTPReplace) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.login.passwords[t.AccountID]
	if !ok {
		return 0, db.ErrNotFound
	}
	c.TOTPSealed, c.TOTPKEKID, c.TOTPLastStep = t.Sealed, t.KEKID, t.Step
	return f.dropOthers(t.AccountID, t.Keep), nil
}

func (f *fakeDB) AddPassword(_ context.Context, p db.PasswordSet) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.accountID(p.AccountID); !ok {
		return db.ErrNotFound
	}
	if _, ok := f.login.passwords[p.AccountID]; ok {
		return db.ErrConflict
	}
	f.login.passwords[p.AccountID] = &db.PasswordCred{Hash: p.Hash, TOTPSealed: p.TOTPSealed, TOTPKEKID: p.TOTPKEKID, TOTPLastStep: p.TOTPStep}
	return nil
}

func (f *fakeDB) RemovePassword(_ context.Context, account, keep int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.login.passwords[account]; !ok {
		return 0, db.ErrNotFound
	}
	if len(f.login.passkeys[account]) == 0 {
		return 0, db.ErrLastMethod
	}
	delete(f.login.passwords, account)
	return f.dropOthers(account, keep), nil
}

func (f *fakeDB) RenamePasskey(_ context.Context, account, id int64, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := slices.IndexFunc(f.login.passkeys[account], func(p db.Passkey) bool { return p.ID == id })
	if i < 0 {
		return db.ErrNotFound
	}
	f.login.passkeys[account][i].Name = name
	return nil
}

func (f *fakeDB) RemovePasskey(_ context.Context, account, id, keep int64) (db.Passkey, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := f.login.passkeys[account]
	i := slices.IndexFunc(list, func(p db.Passkey) bool { return p.ID == id })
	switch {
	case i < 0:
		return db.Passkey{}, 0, db.ErrNotFound
	case len(list) == 1 && f.login.passwords[account] == nil:
		return db.Passkey{}, 0, db.ErrLastMethod
	}
	p := list[i]
	f.login.passkeys[account] = slices.Delete(slices.Clone(list), i, i+1)
	return p, f.dropOthers(account, keep), nil
}

func (f *fakeDB) LoginSessions(_ context.Context, account int64) ([]db.LoginSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []db.LoginSession
	for _, s := range f.loginSessions {
		if s.AccountID == account && s.Kind == db.SessionFull {
			out = append(out, s.LoginSession)
		}
	}
	slices.SortFunc(out, func(a, b db.LoginSession) int { return b.LastSeenAt.Compare(a.LastSeenAt) })
	return out, f.err
}

func (f *fakeDB) RevokeLoginSession(_ context.Context, account, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, s := range f.loginSessions {
		if s.ID == id && s.AccountID == account {
			delete(f.loginSessions, k)
			return nil
		}
	}
	return db.ErrNotFound
}

func (f *fakeDB) RevokeOtherSessions(_ context.Context, account, keep int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dropOthers(account, keep), nil
}

func (f *fakeDB) LoginStatuses(_ context.Context, ids []int64, now time.Time) (map[int64]db.LoginStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[int64]db.LoginStatus{}
	for _, id := range ids {
		a, ok := f.accountID(id)
		if !ok {
			continue
		}
		s := db.LoginStatus{HasPassword: f.login.passwords[id] != nil, Passkeys: len(f.login.passkeys[id])}
		for _, p := range f.login.passkeys[id] {
			if p.CloneSuspectedAt != nil {
				s.CloneSuspected++
			}
		}
		for _, inv := range f.login.invites {
			if inv.AccountID == id && inv.UsedAt == nil && inv.RevokedAt == nil {
				s.InviteExpiresAt = new(inv.ExpiresAt)
			}
		}
		for _, l := range f.login.locks {
			if l.unit == "email" && l.subject == a.Email && l.until.After(now) {
				s.LockedUntil = new(l.until)
			}
		}
		for _, x := range f.loginSessions {
			if x.AccountID == id && x.Kind == db.SessionFull {
				s.Sessions++
			}
		}
		if m := f.login.lastLogin[id]; m != "" {
			s.LastLoginMethod, s.LastLoginAt = m, new(now)
		}
		out[id] = s
	}
	return out, nil
}

func (f *fakeDB) ActiveLocks(_ context.Context, unit string, now time.Time) ([]db.LoginLock, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []db.LoginLock
	for _, l := range f.login.locks {
		if l.unit == unit && l.until.After(now) {
			out = append(out, db.LoginLock{Unit: l.unit, Subject: l.subject, Until: l.until})
		}
	}
	return out, nil
}

func (f *fakeDB) ReleaseLock(_ context.Context, unit, subject, _ string, now time.Time) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// 本物と同じく行は残し、明ける時刻を解除の時刻にする（解除より前の失敗は数えない）。
	var n int64
	for i, l := range f.login.locks {
		if l.unit == unit && l.subject == subject && l.until.After(now) {
			f.login.locks[i].until = now
			n++
		}
	}
	return n, nil
}
